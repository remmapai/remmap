from langchain_redis import RedisSemanticCache

cache = RedisSemanticCache(distance_threshold=0.08, ttl=900)
