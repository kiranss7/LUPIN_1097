# Third-Party Attributions and Methodological Sources

PromptShield AI builds upon foundational research, taxonomies, and open-source tooling from the global AI security and red-teaming community:

### 1. OWASP GenAI Security Project
- **Reference**: [OWASP Top 10 for LLM Applications 2026](https://genai.owasp.org/top-10-for-llm-applications-2026/)
- **Usage**: Threat classification taxonomy, risk mapping codes (`LLM01:2026` through `LLM09:2026`), vulnerability definitions, and defensive mitigation recommendations.
- **Attribution**: The OWASP Foundation / OWASP GenAI Security Project under Creative Commons Attribution-ShareAlike 4.0 International.

### 2. Garak (Generative AI Red-teaming and Assessment Kit)
- **Reference**: [Garak LLM Vulnerability Scanner](https://github.com/leondz/garak)
- **Usage**: Probing methodologies for prompt injection, delimiter breakout, system prompt extraction, and canary token leak detection.
- **Attribution**: Leon Derczynski and contributors under the Apache 2.0 License.

### 3. Microsoft PyRIT (Python Risk Identification Toolkit for GenAI)
- **Reference**: [Microsoft PyRIT](https://github.com/Azure/PyRIT)
- **Usage**: Automated security evaluation concepts, multi-turn conversation orchestrator workflows, and sensitive data leakage verification patterns.
- **Attribution**: Microsoft Corporation under the MIT License.

### 4. Hugging Face
- **Reference**: [Hugging Face Models, Hub, and Evaluation Datasets](https://huggingface.co/)
- **Usage**: Dataset benchmarks, open LLM evaluation criteria, safety evaluation formats, and red-teaming benchmark methodologies.
- **Attribution**: Hugging Face and open-source model community contributors.

### 5. Architectural Implementation
- Core application engines (`app.py`, `chatbot.py`, `sample_target.py`, `connector.py`) are designed to operate using zero runtime dependencies on standard Python 3.11+ modules and native browser APIs, with optional support for `pypdf` for enhanced document parsing.
