<!-- logo -->
<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/about/logo-dark.svg">
    <img src="docs/about/logo.svg" height="84" alt="MCP-CTF-Demo">
  </picture>
</p>
<!-- /logo -->

# MCP-CTF-Demo

A small Python server with six security checks that a language model can call by name, and a page that shows one run of them: what the agent asks, what comes back, and what the defender can see.

[![The project page: the six calls of one run, with the first request and its answer](docs/about/shot-en.webp)](https://siteq8.github.io/MCP-CTF-Demo/)

I went to a capture-the-flag competition with Kali Linux and my own scripts, and met teams that had connected a language model to their tools. This is the demo I made of it, prepared for the SANS Cloud Exchange Summit 2026 under the title "I brought Kali. They brought AI."

The first four checks contact the address you give them. Use them only on systems you own or have written permission to test.

## Run it

It needs Python 3.9 or later and no library.

```bash
git clone https://github.com/SiteQ8/MCP-CTF-Demo.git
cd MCP-CTF-Demo
python3 scripts/mcp-server/mcp_security_server.py --port 8080
```

Ask it what it has, then call a check:

```bash
curl http://localhost:8080 -d '{"method":"tools/list"}'

curl http://localhost:8080 -d '{
  "method": "tools/call",
  "params": {"name": "exploit_chain", "arguments": {"findings": {
    "open_ports": [{"port": 6379, "service": "Redis"}]
  }}}
}'
```

## The six checks

| Tool | Takes | What it returns | What the other side can see |
|---|---|---|---|
| `recon_dns` | `domain` | Its A, MX, TXT, NS, CNAME and AAAA records, and which of 20 common names under it exist | Six questions about the domain, then twenty names in a fixed order, from www to ci |
| `recon_ports` | `target` | Which of 22 TCP ports are open, and the first 200 characters each one sends | Up to 22 attempts to connect, one after another, and a second connection to each open port |
| `recon_headers` | `url` | Which of seven security headers are missing, and a score out of 100 | One HEAD request, from a client that calls itself `MCP-Security-Scanner/1.0` |
| `vuln_ssl` | `host` | The TLS version, the cipher and the certificate, or why the certificate is not trusted | One TLS handshake, without a request after it, and a second one when the certificate is not trusted |
| `exploit_chain` | `findings` | Which of four attack paths the findings point to, each with its MITRE ATT&CK technique | Nothing |
| `report_generate` | `target`, `findings` | The findings, a summary of two sentences, a rating and six recommendations | Nothing |

`exploit_chain` attacks nothing. It holds the findings against four fixed rules and returns text:

| If the findings hold | It answers | Rated | ATT&CK |
|---|---|---|---|
| More than five subdomains | A forgotten subdomain | High | T1584.001 |
| Port 21, 23, 3389, 6379 or 9200 open | An exposed service | Critical | T1190 |
| Port 80, 443, 8080 or 8443 open | A web application | High | T1189 |
| Anything wrong with TLS | A weak TLS connection | High | T1557 |

`report_generate` rates the findings as critical when one of them is critical or one of those five services is open, as high from three high findings, as medium from one, and as low below that.

## Before you connect a model to it

- **Keep it to yourself.** The server listens on this machine only, and refuses requests that come from another website. It asks for no password, so use `--host` only where nobody else can reach it.
- **Let a person confirm.** It does what it is told and asks for no approval, so a person should confirm each call that touches a target.
- **It speaks part of the protocol.** MCP is the Model Context Protocol, by which a language model calls tools. The server answers two of its methods, `tools/list` and `tools/call`, as plain JSON over HTTP. A client that expects the full handshake needs a small bridge.

## Limits

- The DNS records come from `dig`. Without it, only the names are checked.
- `vuln_ssl` gives the fields of a certificate only when the certificate is trusted. A connection it cannot make comes back as an error.
- `recon_headers` still counts `X-XSS-Protection`, which browsers no longer use.
- An open port is enough for a critical rating. Whether Redis asks for a password is for a person to check.
- The recommendations are the same six each time.

## What a bank can take from it

1. Test with an agent too, on your own systems.
2. Decide beforehand which session, account or address may be cut off at once.
3. Watch the order of events, because each of these calls looks harmless alone.
4. Guard your own agents: a login, a limit on calls, a check of what is passed, and a record of each one.
5. Write this attacker into the threat model.
6. Practise against it, in a competition of your own.

The results on the page are a sample about a shop that does not exist.

## Work on it

`python3 -m unittest discover tests` contacts nothing: the connections in it are made up.

<!-- about -->
## The author and the book

<a href="https://cyberingulf.3li.info/"><img src="docs/about/books-en.webp" width="360" align="right" alt="The two books standing side by side, the English textbook in front and the Arabic reference behind it"></a>

MCP-CTF-Demo is by [Ali AlEnezi](https://3li.info), a senior security architect in Kuwait who leads security architecture at one of the largest financial institutions in the country and chairs cybersecurity risk committees in the financial sector in Kuwait and the Arabian Gulf.

Its information is used to update his textbook, [Cybersecurity in the Gulf](https://cyberingulf.3li.info/). The run is repeated whenever agents change the way they work, so the book knows what to tell a defender who is looking for their traces. It adds:

- What each check leaves in the logs of the side that was tested (chapter 19, Security Operations, Threat Intelligence and Incident Response)
- An exercise for a competition of your own, with an agent on one team and its traces for the other (chapter 21, People, Culture and Workforce)
- One run of an agent through six checks, and why each call follows the one before it (chapter 22, Emerging Technologies)

The [About page](https://siteq8.github.io/MCP-CTF-Demo/about/) shows where each of these lands in the book.

<br clear="both">

<div dir="rtl">

## عن الأداة والكتاب

<a href="https://gulfcyber.3li.info/"><img src="docs/about/books-ar.webp" width="360" align="left" alt="الكتابان واقفان جنبا إلى جنب، المرجع العربي في الأمام والكتاب الإنجليزي خلفه"></a>

&rlm;MCP-CTF-Demo خادم صغير فيه ستة فحوص أمنية يستدعيها نموذج لغوي بأسمائها، وتعرض صفحته جولة واحدة منها خطوة بخطوة، فترى ما يطلبه الوكيل وما يراه المدافع.

الأداة من إعداد [علي العنزي](https://3li.info)، وهو مهندس وقيادي في أمن المعلومات يقود هندسة الأمن في إحدى كبرى المؤسسات المالية في الكويت، ويرأس لجانا لمخاطر الأمن السيبراني في القطاع المالي في الكويت والخليج العربي.

تستخدم معلومات الأداة في تحديث كتابه [«المرجع الخليجي الشامل في الأمن السيبراني»](https://gulfcyber.3li.info/).

تعاد هذه الجولة كلما تغيرت طريقة الوكلاء في الفحص، فيعرف الكتاب بماذا ينصح المدافع الذي يبحث عن أثرهم.

- ما يتركه كل فحص من أثر في سجلات الجهة المفحوصة (الفصل 14، مراقبة الأمن والعمليات الأمنية)
- جولة واحدة لوكيل ذكي بين ستة فحوص، ولماذا اختار كل خطوة بعد التي قبلها (الفصل 18، الذكاء الاصطناعي وأمن المعلومات)
- تمرين لمسابقة داخلية، فريق معه وكيل وفريق يبحث عن أثره (الفصل 19، المسيرة المهنية في أمن المعلومات)

في [صفحة عن الأداة](https://siteq8.github.io/MCP-CTF-Demo/about/ar/) موضع كل إضافة من فصول الكتاب.

<br clear="both">

</div>
<!-- /about -->

## License

MIT. See [LICENSE](LICENSE).
