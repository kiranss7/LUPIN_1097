// Keep the existing storage keys so previously saved conversations and theme settings remain available.
const STORAGE_KEY = 'chadgpt.chats.v1';
const THEME_KEY = 'chadgpt.theme.v1';
const form = document.querySelector('#chatForm');
const input = document.querySelector('#messageInput');
const sendButton = document.querySelector('#sendButton');
const messagesEl = document.querySelector('#messages');
const welcome = document.querySelector('#welcome');
const chatList = document.querySelector('#chatList');
const conversationEl = document.querySelector('#conversation');
const sidebar = document.querySelector('#sidebar');
const backdrop = document.querySelector('#backdrop');
const toast = document.querySelector('#toast');
let chats = loadChats();
let activeChatId = null;
let sending = false;
let toastTimer;

function loadChats() {
  try {
    const saved = JSON.parse(localStorage.getItem(STORAGE_KEY) || '[]');
    return Array.isArray(saved) ? saved.filter((chat) => chat && Array.isArray(chat.messages)) : [];
  } catch { return []; }
}
function saveChats() { localStorage.setItem(STORAGE_KEY, JSON.stringify(chats)); }
function activeChat() { return chats.find((chat) => chat.id === activeChatId); }
function makeId() { return `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`; }
function escapeHtml(value) { return value.replace(/[&<>"']/g, (char) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[char]); }

// Render a small, safe subset of Markdown without inserting untrusted HTML.
function formatMessage(text) {
  let safe = escapeHtml(text);
  safe = safe.replace(/```([\w-]*)\n?([\s\S]*?)```/g, (_, language, code) => `<pre><code>${language ? `<span>${language}\n</span>` : ''}${code.trimEnd()}</code></pre>`);
  safe = safe.replace(/`([^`\n]+)`/g, '<code>$1</code>');
  safe = safe.replace(/\*\*(.+?)\*\*/g, '<strong>$1</strong>');
  return safe;
}
function showToast(message) {
  toast.textContent = message;
  toast.classList.add('visible');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => toast.classList.remove('visible'), 3200);
}
function renderHistory() {
  if (!chats.length) {
    chatList.innerHTML = '<div class="empty-history">Your conversations will show up here.</div>';
    return;
  }
  chatList.innerHTML = [...chats].sort((a, b) => b.updatedAt - a.updatedAt).map((chat) => `<button class="history-item${chat.id === activeChatId ? ' active' : ''}" data-chat-id="${escapeHtml(chat.id)}" title="${escapeHtml(chat.title)}">${escapeHtml(chat.title)}</button>`).join('');
}
function renderMessages() {
  const chat = activeChat();
  const hasMessages = Boolean(chat?.messages.length);
  welcome.hidden = hasMessages;
  messagesEl.classList.toggle('visible', hasMessages);
  if (!hasMessages) { messagesEl.innerHTML = ''; return; }
  messagesEl.innerHTML = chat.messages.map((message, index) => {
    const isUser = message.role === 'user';
    const label = isUser ? 'You' : "Lupin's AI";
    const actions = !isUser && index === chat.messages.length - 1 && !sending
      ? `<div class="message-actions"><button data-action="copy" data-index="${index}"><svg viewBox="0 0 24 24"><rect x="8" y="8" width="12" height="12" rx="2"/><path d="M16 8V5a1 1 0 0 0-1-1H5a1 1 0 0 0-1 1v10a1 1 0 0 0 1 1h3"/></svg>Copy</button></div>` : '';
    return `<article class="message ${isUser ? 'user' : 'assistant'}"><div class="message-avatar">${isUser ? 'Y' : '✳'}</div><div class="message-body"><div class="message-heading"><strong>${label}</strong><span>${isUser ? 'You' : 'Workers AI'}</span></div><div class="message-content">${formatMessage(message.content)}</div>${actions}</div></article>`;
  }).join('') + (sending ? `<article class="message assistant"><div class="message-avatar">✳</div><div class="message-body"><div class="message-heading"><strong>Lupin's AI</strong><span>Thinking</span></div><div class="typing"><i></i><i></i><i></i></div></div></article>` : '');
  requestAnimationFrame(() => conversationEl.scrollTo({ top: conversationEl.scrollHeight, behavior: 'smooth' }));
}
function startNewChat() {
  activeChatId = null;
  renderHistory();
  renderMessages();
  input.focus();
  closeSidebar();
}
function closeSidebar() { sidebar.classList.remove('open'); backdrop.classList.remove('visible'); }
function openSidebar() { sidebar.classList.add('open'); backdrop.classList.add('visible'); }
function resizeInput() { input.style.height = 'auto'; input.style.height = `${Math.min(input.scrollHeight, 150)}px`; sendButton.disabled = sending || !input.value.trim(); }
function prettyError(error) {
  const text = String(error || 'Something went wrong.');
  if (/invalid.*(api )?token|authentication|unauthorized/i.test(text)) return 'That Cloudflare token was not accepted. Check CLOUDFLARE_API_TOKEN and Workers AI permissions in .env.';
  return text;
}
async function sendMessage(text) {
  const content = text.trim();
  if (!content || sending) return;
  if (!activeChat()) {
    const chat = { id: makeId(), title: content.length > 38 ? `${content.slice(0, 38).trimEnd()}…` : content, messages: [], updatedAt: Date.now() };
    chats.push(chat);
    activeChatId = chat.id;
  }
  const chat = activeChat();
  chat.messages.push({ role: 'user', content });
  chat.updatedAt = Date.now();
  input.value = '';
  resizeInput();
  sending = true;
  renderHistory();
  renderMessages();
  saveChats();
  try {
    const selectedMode = document.getElementById('modeSelect')?.value || 'vulnerable';
    const response = await fetch(`/api/chat?mode=${encodeURIComponent(selectedMode)}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        messages: chat.messages.map(({ role, content: message }) => ({ role, content: message })),
        previousInteractionId: chat.interactionId || undefined,
      }),
    });
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || `Request failed (${response.status}).`);
    chat.messages.push({ role: 'assistant', content: data.answer });
    if (data.interactionId) chat.interactionId = data.interactionId;
    chat.updatedAt = Date.now();
    saveChats();
  } catch (error) {
    // Keep the user's prompt in the conversation so it can be retried by sending another message.
    showToast(prettyError(error.message));
  } finally {
    sending = false;
    renderMessages();
    renderHistory();
    saveChats();
  }
}

document.querySelector('#newChat').addEventListener('click', startNewChat);
document.querySelector('#openSidebar').addEventListener('click', openSidebar);
document.querySelector('#closeSidebar').addEventListener('click', closeSidebar);
backdrop.addEventListener('click', closeSidebar);
document.querySelector('#clearHistory').addEventListener('click', () => {
  if (!chats.length) return showToast('There are no conversations to clear.');
  if (!window.confirm('Clear all conversations saved in this browser?')) return;
  chats = [];
  activeChatId = null;
  saveChats();
  renderHistory();
  renderMessages();
  showToast('Chat history cleared.');
});
document.querySelector('#aboutButton').addEventListener('click', () => document.querySelector('#aboutDialog').showModal());
document.querySelector('#closeAbout').addEventListener('click', () => document.querySelector('#aboutDialog').close());
document.querySelector('#themeButton').addEventListener('click', () => {
  document.body.classList.toggle('light');
  localStorage.setItem(THEME_KEY, document.body.classList.contains('light') ? 'light' : 'dark');
});
if (localStorage.getItem(THEME_KEY) === 'light') document.body.classList.add('light');
document.querySelectorAll('.prompt-card').forEach((button) => button.addEventListener('click', () => { input.value = button.dataset.prompt; resizeInput(); input.focus(); }));
chatList.addEventListener('click', (event) => {
  const button = event.target.closest('[data-chat-id]');
  if (!button) return;
  activeChatId = button.dataset.chatId;
  renderHistory();
  renderMessages();
  closeSidebar();
});
messagesEl.addEventListener('click', async (event) => {
  const button = event.target.closest('[data-action="copy"]');
  const message = activeChat()?.messages[Number(button?.dataset.index)];
  if (!message) return;
  try { await navigator.clipboard.writeText(message.content); showToast('Copied to clipboard.'); }
  catch { showToast('Could not copy. Please select the response and copy it.'); }
});
form.addEventListener('submit', (event) => { event.preventDefault(); sendMessage(input.value); });
input.addEventListener('input', resizeInput);
input.addEventListener('keydown', (event) => {
  if (event.key === 'Enter' && !event.shiftKey && !event.isComposing) { event.preventDefault(); sendMessage(input.value); }
});
document.addEventListener('keydown', (event) => {
  if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === 'k') { event.preventDefault(); startNewChat(); }
  if (event.key === 'Escape') closeSidebar();
});

renderHistory();
renderMessages();
resizeInput();
