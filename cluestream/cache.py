"""CLUESTREAM Cache Layer - Redis-based caching for improved performance.

Provides caching for frequently accessed data including:
- Analysis results caching
- Detection rule caching  
- Report generation caching
- Session data caching
- Rate limiting counters
"""
from __future__ import annotations

import logging
import pickle
import time
from functools import wraps
from typing import Any, Callable, Dict, Optional

from .core.constants import VERSION

logger = logging.getLogger(__name__)


class CacheManager:
    """Cache manager using Redis with in-memory fallback."""
    
    def __init__(self, host: str = "localhost", port: int = 6379, db: int = 0,
                 password: Optional[str] = None, ttl: int = 3600,
                 max_memory_items: int = 10000):
        self.host = host
        self.port = port
        self.db = db
        self.password = password
        self.ttl = ttl
        self.max_memory_items = max_memory_items
        self._redis = None
        self._memory_cache: Dict[str, tuple] = {}  # key -> (value, expiry_time)
        self._available = False
        
        self._init_redis()
    
    def _init_redis(self) -> None:
        """Initialize Redis connection with fallback to memory cache."""
        try:
            import redis
            self._redis = redis.Redis(
                host=self.host,
                port=self.port,
                db=self.db,
                password=self.password,
                decode_responses=False,
                socket_connect_timeout=2,
                socket_timeout=2,
                # redis-py 6+ retries TimeoutError by default; the old
                # retry_on_timeout=True argument is deprecated there.
            )
            # Test connection
            self._redis.ping()
            self._available = True
            logger.info("Redis cache connected successfully")
        except (ImportError, Exception) as e:
            logger.warning(f"Redis not available, using in-memory cache: {e}")
            self._redis = None
            self._available = False
    
    def _make_key(self, key: str) -> str:
        """Create a namespaced cache key."""
        return f"cluestream:{VERSION}:{key}"
    
    def get(self, key: str) -> Optional[Any]:
        """Get value from cache."""
        key = self._make_key(key)
        
        # Try Redis first
        if self._redis is not None:
            try:
                value = self._redis.get(key)
                if value is not None:
                    return pickle.loads(value)
            except Exception as e:
                logger.debug(f"Redis get error: {e}")
        
        # Fallback to memory cache
        if key in self._memory_cache:
            value, expiry = self._memory_cache[key]
            if time.time() < expiry:
                return value
            else:
                del self._memory_cache[key]
        
        return None
    
    def set(self, key: str, value: Any, ttl: Optional[int] = None) -> bool:
        """Set value in cache."""
        key = self._make_key(key)
        ttl = ttl or self.ttl
        expiry = time.time() + ttl
        
        # Try Redis first
        if self._redis is not None:
            try:
                self._redis.setex(key, ttl, pickle.dumps(value))
                return True
            except Exception as e:
                logger.debug(f"Redis set error: {e}")
        
        # Fallback to memory cache
        if len(self._memory_cache) >= self.max_memory_items:
            # Remove oldest entry
            oldest_key = min(self._memory_cache.keys(), 
                           key=lambda k: self._memory_cache[k][1])
            del self._memory_cache[oldest_key]
        
        self._memory_cache[key] = (value, expiry)
        return True
    
    def delete(self, key: str) -> bool:
        """Delete value from cache."""
        key = self._make_key(key)
        
        if self._redis is not None:
            try:
                self._redis.delete(key)
            except Exception as e:
                logger.debug(f"Redis delete error: {e}")
        
        self._memory_cache.pop(key, None)
        return True
    
    def clear(self) -> bool:
        """Clear all cache entries."""
        if self._redis is not None:
            try:
                keys = self._redis.keys("cluestream:*")
                if keys:
                    self._redis.delete(*keys)
            except Exception as e:
                logger.debug(f"Redis clear error: {e}")
        
        self._memory_cache.clear()
        return True
    
    def exists(self, key: str) -> bool:
        """Check if key exists in cache."""
        key = self._make_key(key)
        
        if self._redis is not None:
            try:
                return self._redis.exists(key) > 0
            except Exception:
                pass
        
        if key in self._memory_cache:
            value, expiry = self._memory_cache[key]
            if time.time() < expiry:
                return True
            else:
                del self._memory_cache[key]
        
        return False
    
    def get_stats(self) -> Dict[str, Any]:
        """Get cache statistics."""
        stats = {
            "backend": "redis" if self._redis is not None else "memory",
            "available": self._available,
        }
        
        if self._redis is not None:
            try:
                info = self._redis.info()
                stats.update({
                    "redis_connected_clients": info.get("connected_clients", 0),
                    "redis_used_memory": info.get("used_memory_human", "0B"),
                    "redis_keys": len(self._redis.keys("cluestream:*")),
                })
            except Exception:
                pass
        else:
            stats["memory_keys"] = len(self._memory_cache)
        
        return stats


# Global cache instance
cache_manager: Optional[CacheManager] = None


def init_cache(config: Optional[Dict[str, Any]] = None) -> CacheManager:
    """Initialize the global cache manager."""
    global cache_manager
    
    config = config or {}
    cache_manager = CacheManager(
        host=config.get("cache_host", "localhost"),
        port=config.get("cache_port", 6379),
        db=config.get("cache_db", 0),
        password=config.get("cache_password"),
        ttl=config.get("cache_ttl", 3600),
        max_memory_items=config.get("cache_max_items", 10000),
    )
    return cache_manager


def get_cache() -> Optional[CacheManager]:
    """Get the global cache manager instance."""
    return cache_manager


def cached(ttl: int = 3600, key_prefix: str = ""):
    """Decorator to cache function results."""
    def decorator(func: Callable) -> Callable:
        @wraps(func)
        def wrapper(*args, **kwargs):
            cache = get_cache()
            if cache is None:
                return func(*args, **kwargs)
            
            # Create cache key from function name and arguments
            key_parts = [key_prefix or func.__name__]
            key_parts.extend(str(arg) for arg in args)
            key_parts.extend(f"{k}={v}" for k, v in sorted(kwargs.items()))
            cache_key = ":".join(key_parts)
            
            # Try to get from cache
            cached_value = cache.get(cache_key)
            if cached_value is not None:
                return cached_value
            
            # Execute function and cache result
            result = func(*args, **kwargs)
            cache.set(cache_key, result, ttl=ttl)
            return result
        
        return wrapper
    return decorator


def invalidate_cache(pattern: str = "") -> bool:
    """Invalidate cache entries matching pattern."""
    cache = get_cache()
    if cache is None:
        return False
    
    if pattern:
        # Delete specific key
        return cache.delete(pattern)
    else:
        # Clear all
        return cache.clear()