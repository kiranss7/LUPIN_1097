# Testing

Run from the project folder on Windows:

```powershell
& "$env:LOCALAPPDATA\Python\bin\python.exe" -m unittest discover -s tests -v
```

The standard-library suites exercise the existing dashboard routes, assessment and review persistence, HTML escaping/report output, loopback connector policy, chatbot HTTP APIs, conversation persistence/isolation, vulnerable/protected prompt scenarios, RAG permissions, mock tools and confirmation, uploads, provider errors, and scanner evidence captured from actual conversation API calls. Tests use temporary databases and local loopback HTTP servers. Provider tests do not make hosted calls; browser tests and live hosted-provider integration tests are not automated.

The current test suite contains 24 tests, including automatic scan triggering for regular chat and suppression for assessment chats. A passing suite demonstrates the covered local deterministic paths; it does not certify the application, prove security against arbitrary prompts, or test third-party providers. When changing the frontend, start the local app and manually verify both pages and the assessment progress/evidence flow.
