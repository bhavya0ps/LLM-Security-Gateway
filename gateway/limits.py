"""Atomic token bucket on Redis; process-local implementation for offline demo only."""
import math
import time
import threading

LUA = """
local nowparts = redis.call('TIME')
local now = tonumber(nowparts[1]) + tonumber(nowparts[2])/1000000
local capacity = tonumber(ARGV[1])
local refill = tonumber(ARGV[2])
local data = redis.call('HMGET', KEYS[1], 'tokens', 'last')
local tokens = tonumber(data[1]) or capacity
local last = tonumber(data[2]) or now
tokens = math.min(capacity, tokens + math.max(0, now-last)*refill)
local allowed = 0
local retry = 0
if tokens >= 1 then
  tokens = tokens-1
  allowed = 1
else
  retry = math.ceil((1-tokens)/refill)
end
redis.call('HSET', KEYS[1], 'tokens', tostring(tokens), 'last', tostring(now))
redis.call('EXPIRE', KEYS[1], math.ceil(capacity/refill)+60)
return {allowed, math.floor(tokens), retry}
"""

class MemoryBucket:
    def __init__(self, clock=time.monotonic):
        self.clock = clock
        self.data = {}
        self.lock = threading.Lock()

    def take(self, key, capacity, refill):
        with self.lock:
            now = self.clock()
            tokens, last = self.data.get(key, (capacity, now))
            tokens = min(capacity, tokens + max(0,now-last)*refill)
            ok = tokens >= 1
            if ok:
                tokens -= 1
            self.data[key] = (tokens,now)
            return ok, math.floor(tokens), 0 if ok else math.ceil((1-tokens)/refill)

    def ping(self):
        return True

class RedisBucket:
    def __init__(self, url):
        import redis
        self.client=redis.Redis.from_url(url,socket_connect_timeout=2,socket_timeout=2)
        self.script=self.client.register_script(LUA)

    def take(self, key, capacity, refill):
        ok, left, retry = self.script(keys=["gateway:bucket:"+key],args=[capacity,refill])
        return bool(ok), int(left), int(retry)

    def ping(self):
        return self.client.ping()
