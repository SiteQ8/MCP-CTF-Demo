# <img src="docs/about/mark.svg" width="36" height="36" alt="" align="center"> MCP-CTF-Demo

<!-- film -->
![Eleven seconds of MCP-CTF-Demo: in the upper window six calls to the server and their answers, in the lower one the log of an invented shop, which writes twenty names, then port numbers, one request and one handshake, and nothing for the last two calls](docs/flow.gif)

Watch an AI agent test a target step by step, and what the defender sees.

**[How it works](https://siteq8.github.io/MCP-CTF-Demo/)** | [بالعربية](#بالعربية)
<!-- /film -->

It is a small Python server with six security checks that a language model can call by name. In the film the upper window shows the six calls, sent by hand in the order an agent takes, and the lower one the log of the shop they test, a stand-in that runs on the same machine.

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

The answers on the page are the server’s own, about a shop that does not exist.

## Work on it

`python3 -m unittest discover tests` contacts nothing: the connections in it are made up.

<!-- about -->
## In my textbook

<a href="https://cyberingulf.3li.info/"><img src="docs/about/books-en.webp" width="280" align="right" alt="The two books standing side by side, the English textbook in front and the Arabic reference behind it"></a>

Chapter 22 of my textbook, [Cybersecurity in the Gulf](https://cyberingulf.3li.info/), looks at what attackers and defenders do with language models, and asks that a model’s actions be bounded, logged and reviewed. The competitions where this demonstration began are in chapter 21.

MCP-CTF-Demo is the work of [Ali AlEnezi](https://3li.info), a senior security architect in Kuwait. [My other tools](https://github.3li.info/)

<br clear="both">

<div dir="rtl">

## بالعربية

<!-- film-ar -->
![إحدى عشرة ثانية من MCP-CTF-Demo، في النافذة العليا ستة طلبات إلى الخادم وأجوبتها، وفي السفلى سجل متجر مخترع يكتب عشرين اسما ثم أرقام المنافذ ثم طلبا واحدا ومصافحة، ولا يكتب شيئا في الطلبين الأخيرين](docs/flow-ar.gif)

شاهد وكيلا ذكيا يفحص هدفا خطوة خطوة، وما يراه المدافع.

**[شرحها](https://siteq8.github.io/MCP-CTF-Demo/ar/)**
<!-- /film-ar -->

<a href="https://gulfcyber.3li.info/"><img src="docs/about/books-ar.webp" width="280" align="left" alt="الكتابان واقفان جنبا إلى جنب، المرجع العربي في الأمام والكتاب الإنجليزي خلفه"></a>

في الفصل 14 من كتابي [«المرجع الخليجي الشامل في الأمن السيبراني»](https://gulfcyber.3li.info/) أن حدثين لا يعني أحدهما وحده شيئا قد يعنيان معا اختراقا، وهذه الطلبات الستة مثال على ذلك، أما مسابقات التقاط العلم التي بدأ منها هذا العرض ففي الفصل 19.

&rlm;MCP-CTF-Demo من عمل [علي العنزي](https://3li.info)، وهو مهندس وقيادي في أمن المعلومات في الكويت، و[هذه بقية أدواتي](https://github.3li.info/ar/).

<br clear="both">

</div>
<!-- /about -->

## License

MIT. See [LICENSE](LICENSE).
