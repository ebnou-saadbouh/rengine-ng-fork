"""ASM AI layer: OpenAI-compatible client + AI-assisted features.

Kept separate from reNgine's own LLM package so the core LLM features stay
untouched. Every provider (OpenAI, Anthropic, OpenRouter, local Ollama) is
reached through one OpenAI-compatible client (see client.py).
"""
