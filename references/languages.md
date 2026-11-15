# Reference language selector

**When this applies:** a reference language other than English is requested.

Use an explicitly requested reference language first; otherwise use the request language. The default and fallback is English.

Only English references are bundled. If another language is requested, use the matching English topic from the [context router](../SKILL.md#context-router) and state that no translated reference is bundled. Do not invent a translated file or load every reference to choose a language.

Keep script names, flags, JSON keys, hashes, commit identifiers, CVSS vectors, API identifiers, and example syntax exactly as documented. The response language is independent of the reference language.
