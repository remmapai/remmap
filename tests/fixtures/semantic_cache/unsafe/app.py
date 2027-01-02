from langchain_core.caches import InMemorySemanticCache

llm_cache = InMemorySemanticCache(similarity_threshold=0.6)
