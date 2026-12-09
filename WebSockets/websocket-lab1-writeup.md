# WebSocket — Manipulating Messages to Exploit Vulnerabilities

| Field | Detail |
|---|---|
| Lab | Manipulating WebSocket messages to exploit vulnerabilities |
| Platform | PortSwigger Web Security Academy |
| Vulnerability | Cross-Site Scripting (XSS) through a WebSocket chat message — the server forwards chat messages to the support agent without encoding them, and the agent's page renders them as raw HTML |
| CWE | CWE-79: Improper Neutralization of Input During Web Page Generation (Cross-site Scripting) |
| Severity | Medium |
| Date | 8 December 2026 |
| Author | Md Jahidur Rahman Jahid |

## Summary

The shop has a live chat, built on WebSockets. A chat
message travels as a JSON object over the open WebSocket
connection, the server forwards it to the support agent,
and the agent's page shows it in the chat window. The
problem: the server does not encode the message content,
and the agent's page inserts it into the page as raw HTML
instead of plain text. Any HTML in a message is therefore
rendered — and any JavaScript in it runs — in the agent's
browser.

Typing HTML in the chat box does not work, because the
page's own JavaScript encodes `<` and `>` before sending.
But that encoding happens in the browser, before the
message reaches the network. Intercepting the message in
Burp, after the page has done its encoding, lets you send
raw HTML straight to the server — and the server passes it
on to the agent untouched.

## Steps to Reproduce

1. Open the lab and click **Live chat**. The browser opens
   the WebSocket with a normal HTTP handshake:

```http
GET /chat HTTP/1.1
Host: [lab].web-security-academy.net
Upgrade: websocket
Connection: Upgrade
Sec-WebSocket-Key: [random value]
```

   The server answers `101 Switching Protocols`, and the
   connection stays open.

2. Send a normal message, like `hello`. In Burp, go to
   **Proxy → WebSockets history** and find it:

```json
{"message":"hello"}
```

   The support agent (Hal Pline) replies, and his messages
   arrive in the same format:

```json
{"user":"Hal Pline","content":"For every question you ask, I'll ask you five more."}
```

   Most of the other entries in the history are 4-byte
   ping/pong frames — the heartbeat that keeps the
   connection alive.

3. Failed attempt: type `<b>hello</b>` in the chat box.
   The page's JavaScript encodes it before sending, so the
   message on the wire is:

```json
{"message":"&lt;b&gt;hello&lt;/b&gt;"}
```

   The chat window shows the literal text `<b>hello</b>` —
   nothing renders as HTML. The chat box can never deliver
   raw HTML, because the encoding happens in the browser
   before the message is sent.

4. Turn on **Proxy → Intercept** in Burp, then send any
   message in the chat (for example `test`). Burp pauses
   the outgoing WebSocket message. Edit the content to
   raw HTML, keeping the JSON shape:

```json
{"message":"<img src=x onerror=alert(1)>"}
```

   Click **Forward**. This works because Burp sits
   downstream of the page's encoding step — the page has
   already finished its job when it handed the message to
   the network, so nothing re-encodes the edited message.

5. The server forwards the raw HTML to the agent, and the
   agent's page inserts it as HTML. The browser tries to
   load the image `x`, which does not exist, so the image
   fails to load and the `onerror` handler fires, running
   `alert(1)` in the agent's browser. The lab is solved.

Why it works: two flaws together. First, the server trusts
whatever comes over the WebSocket and forwards it without
filtering or encoding it. Second, the agent's page renders
message content as HTML instead of plain text. Either flaw
alone would not be enough — the server-side pass-through
plus the client-side raw-HTML rendering is the attack.
Client-side encoding in the chat box is not a fix, because
anyone who can send a WebSocket message directly (with
Burp, or with their own script) bypasses it completely.

## Evidence

The first message in Burp's WebSockets history — a plain
`hello` as JSON, with the agent's reply in the chat window.

![WebSockets history showing the hello message as JSON](Images/websocket-lab1-hello-message.png)

The failed probe — the page encoded `<b>hello</b>` into
`&lt;b&gt;hello&lt;/b&gt;` before sending, and the chat
shows the literal text.

![Encoded b-tag message in WebSockets history](Images/websocket-lab1-alert-popup.png)

The intercepted message in Burp, edited to the raw
`<img src=x onerror=alert(1)>` payload, before forwarding.

![Intercepted WebSocket message with the img payload](Images/websocket-lab1-encoded-b-tag.png)

The `alert(1)` popup firing after the message was
forwarded — the lab marked itself solved.

![alert(1) popup in the browser](Images/websocket-lab1-intercept-payload.png)

## Impact

An attacker who can send a chat message can:

- Run JavaScript in the support agent's browser — read
  the agent's chat history, see other customers' messages,
  and act as the agent inside the shop.
- Steal the agent's session or credentials, or redirect
  the agent to a phishing page.
- Use the agent's trusted position to attack other users
  or staff who open the same chat.

## Remediation

- Encode message content when displaying it — insert it
  as plain text (`textContent`), never as raw HTML
  (`innerHTML`). This is the real fix, and it has to be
  where the message is shown, not where it is typed.
- Treat WebSocket messages like any other untrusted input
  on the server: validate and encode them there too.
  Client-side encoding alone is not a defence, because an
  attacker can send a WebSocket message without using the
  page at all.
- As defence in depth, set a Content Security Policy (CSP)
  that blocks inline event handlers like `onerror`.

## Detection (SOC)

- Alert on HTML or JavaScript in chat message content in
  the application logs — tags like `<img`, `<script`, or
  event handlers like `onerror=` in a message field that
  should only ever hold plain text.
- Alert on WebSocket messages carrying encoded-then-decoded
  payloads, or on messages whose content differs sharply
  from what the chat page normally sends.
- Alert on `alert()`-style payloads and known XSS probe
  strings (`onerror=`, `onload=`, `javascript:`) anywhere
  in user-submitted fields, including WebSocket traffic —
  not just in HTTP requests.

## References

- PortSwigger lab — Manipulating WebSocket messages to exploit vulnerabilities: https://portswigger.net/web-security/websockets/lab-manipulating-messages-to-exploit-vulnerabilities
- PortSwigger — WebSockets: https://portswigger.net/web-security/websockets
- CWE-79: https://cwe.mitre.org/data/definitions/79.html
