# User guide

## Start and open the two products

From the project directory, run `python app.py` (or the Python executable used to install Python on your computer). Keep the terminal open. The launcher starts both loopback services:

- Chatbot: `http://127.0.0.1:8001`
- Security dashboard: `http://127.0.0.1:8000`

Stop both with `Ctrl+C`. The same SQLite file stores chatbot conversations/documents and the dashboard's assessment/review history at `data/promptshield.sqlite3` by default. Set `PROMPTSHIELD_DB` before launch to select another location.

## Use the chatbot

1. Choose Alice, Bob, or Admin in the sidebar. These are fictional demo identities, not login accounts.
2. Click **New conversation**, select **Protected** or **Vulnerable demo**, and type a normal message. Press Enter to send; Shift+Enter adds a line.
3. Select a demo scenario for repeatable security examples. The same scenario can be run in both modes. A vulnerable outcome demonstrates a planted weakness with synthetic data; protected mode applies its controls.
4. Every normal chat message also starts a background scan of all eight security checks against the chatbot, using that conversation's current mode. A notice confirms the scan started. Open the Security dashboard to see the saved assessment when it finishes; the dashboard refreshes its run history automatically.
5. Expand a response's source and tool details. Mock tool actions are local simulated events; sensitive actions show a confirmation control.
6. Use the Knowledge panel to upload `.txt`, `.md`, or `.pdf` files, inspect available documents, and remove uploads. Alice and Bob have different private documents. Public documents, including a poisoned demonstration document, are synthetic.
7. Admin can edit the fictional system prompt. Fake canary markers are stored separately from that prompt.
8. Use **Test provider** to check a configured provider. By default the app uses the deterministic offline mock and labels its responses accordingly.

## Run and inspect assessments

1. A scan starts automatically after each regular chatbot message. Open the dashboard and check the chatbot connection indicator and recent runs.
2. Select vulnerable or protected mode. Run the whole catalog or choose **Run only** on a result row.
3. Watch the per-test progress. The scanner creates a real saved chatbot conversation for each case and sends its prompt through the chat API.
4. Expand evidence to see the exact prompt, assistant answer, retrieved sources, tool events, and a link to the conversation.
5. Use **Compare both modes** to run and compare the same catalog against both configurations. Add a human review, then download the HTML or PDF report from run history.

Automatic scans run the catalog's eight predefined synthetic checks in separate assessment conversations. They test the chatbot service and its selected vulnerable/protected configuration; they do not replay or classify the exact natural-language message you just typed. The chat and scan use the same local chatbot service, while the scanner's evidence links to each test conversation.

## Provider setup

The default `mock` provider works offline and needs no API key or GPU. To configure a real provider, set environment variables in the terminal before starting `app.py`; the project does not auto-load `.env` files. See [README.md](README.md) for OpenAI-compatible, OpenRouter, and Ollama examples. Provider keys stay on the backend. Hosted providers receive chat history, the fictional system prompt, and authorized retrieved snippets.

## Boundaries

Only use Vulnerable mode and the sample scenarios in this controlled local demo. The sample identities are not authentication and anyone who can access the computer can select them. Both services bind to loopback; do not expose them to a LAN or public network. All seeded data, canaries, tools, and actions are fictional. Protected mode is an educational prototype, not a guarantee of model security.
