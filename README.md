# DNSRebindLab

![License](https://img.shields.io/badge/License-MIT-green) ![Python](https://img.shields.io/badge/Python-3.9%2B-blue) ![Platform](https://img.shields.io/badge/platform-macOS%20%7C%20Linux-lightgrey)

> A local-only lab that shows how DNS rebinding works and which defenses stop it.

DNSRebindLab runs three tiny pieces on `127.0.0.1`: a DNS server that answers a lab hostname with one address first and then with `127.0.0.1` and a TTL of 0, a "victim" HTTP service, and a scripted demo. The demo shows the attack succeeding against an unprotected service and failing once Host header validation is on.

## Overview

DNS rebinding tricks a browser into sending requests to a local service under an attacker's hostname. The browser's same-origin check passes, because the origin is the hostname, not the address. The fix is on the service: check the `Host` header and require an auth token. This lab lets you see both sides without touching anything outside your machine.

## Features

- Stdlib DNS server over UDP, bound to `127.0.0.1` on a high port, with hand-written packet encode and decode
- Rebinding answers: first answer is a lab address, later answers are `127.0.0.1`, TTL 0
- Victim HTTP service on `127.0.0.1` with switchable defenses: Host header allowlist and auth token
- Attacker page that walks through the steps
- Scripted demo: `python3 lab.py demo` runs unprotected, then with Host validation, and prints what happened
- Unit tests for the DNS packet code and the Host check

## Usage

```bash
python3 lab.py demo               # scripted attack: no defenses, Host check, auth token
python3 lab.py dns                # run only the DNS server (default port 5380)
python3 lab.py victim --host-check --token secret   # run only the victim service (default port 8081)
python3 lab.py attacker           # serve the attacker explainer page (default port 8082)
python3 -m unittest discover -s tests -p 'test_*.py'
```

The demo needs no root and no network. It takes about 4 seconds because it waits for a DNS TTL three times.

What the demo does, per scenario:

1. A stand-in browser asks the lab DNS server for `rebind.lab.test` and gets `192.0.2.10` with TTL 1. That is a documentation address. The lab never connects to it.
2. It waits for the TTL to run out and asks again. The answer is now `127.0.0.1` with TTL 0.
3. It requests `/secret` from the victim with `Host: rebind.lab.test:<port>`.
4. With no defenses the victim answers 200 and the data leaks. With the Host allowlist it answers 403. With a token it answers 401.
5. A normal local request (`Host: 127.0.0.1:<port>`) still gets 200 in every scenario.

The browser here is a small Python stand-in, not a real one. Real browsers cache DNS longer than the TTL and need the page and the victim on the same port, so a real attack takes more work. The attacker page explains this.

Ports must be 0 to 65535 (`0` picks a free one). If a port is taken, the command says so and exits with 1. Ctrl-C stops `dns`, `victim` and `attacker` with exit 0, and stops a running `demo` with exit 130. Every server shuts down when the command ends, so no process or open port is left behind, and you can run `demo` as many times in a row as you like. `python3 lab.py --version` prints the version, and `./lab.py` works because the script is executable.

To query the DNS server yourself, run `python3 lab.py dns`, then run `dig +norecurse -p 5380 @127.0.0.1 rebind.lab.test` twice and compare the answers.

## Requirements

- Python 3.9 or newer, standard library only

## Safe Use

This lab is for learning and for testing services you own. Everything binds to `127.0.0.1` only. The code refuses any other bind address and never contacts an external host. Do not point it at systems you do not own, and do not change the bind address.

## Tech Stack

- Python (standard library: `socket`, `struct`, `http.server`, `threading`)

## License

MIT © 2026 Sudarshan Kishor Chaudhari (SudarshanTechLabs) — see [LICENSE](LICENSE).

---

## About

I'm Sudarshan Kishor Chaudhari, a Senior Quality Engineer, Test Automation specialist, and AI systems builder based in Bangkok, Thailand.

I have 13+ years of experience in software quality engineering, working across SaaS, fintech, gaming, web, mobile, cloud, and digital signage platforms. My background combines hands-on test automation with QA leadership, test strategy, CI/CD, release quality, production investigation, and cross-platform validation.

Alongside my professional QA career, I run [SudarshanTechLabs](https://sudarshantechlabs.com/), my independent engineering and product lab where I design, build, test, and ship software across Android, web, AI, cybersecurity, developer tooling, and cross-platform applications.

### What I work on

- ⚙️ **Quality Engineering & Test Automation** — Playwright, Selenium, Cypress, Appium, API testing, automation frameworks, end-to-end testing, CI/CD, release gates, GitHub Actions, risk-based testing, and production validation
- 🤖 **AI Systems & Automation** — AI agents, multi-agent orchestration, MCP servers, AI-assisted QA, prompt tooling, developer workflows, automation systems, and Claude Code plugins
- 📱 **Mobile & Cross-Platform Applications** — Android applications built with Kotlin and Jetpack Compose, Google Play releases, automated build and publishing pipelines, and cross-platform development spanning iOS, web, Windows, and macOS
- 🌐 **Web Applications & Platforms** — Full-stack applications using Next.js, TypeScript, Firebase, Cloudflare, REST APIs, and modern web infrastructure
- 🛠️ **Developer Tooling & CLI Engineering** — Rust, Python, TypeScript, CLI utilities, multi-repository tooling, build automation, release tooling, and engineering productivity systems
- 🛡️ **Cybersecurity & Observability** — Threat detection, log analysis, security auditing, vulnerability assessment, monitoring, and security-focused developer tools
- 📺 **Digital Signage & Device Platforms** — Content validation, playback testing, device compatibility, production investigation, monitoring, and QA across diverse hardware and operating-system environments

My work sits at the intersection of quality engineering, automation, AI, and software development. I approach products with a QA mindset from the beginning: understanding failure modes, designing for testability, automating repetitive work, and building release confidence into the engineering process.

Through SudarshanTechLabs, I also build products and tools from idea to production, covering architecture, development, testing, CI/CD, release automation, monitoring, and ongoing maintenance.

🌐 [sudarshantechlabs.com](https://sudarshantechlabs.com/) · 💼 [LinkedIn](https://linkedin.com/in/sudarshan-chaudhari) · 🐙 [GitHub](https://github.com/SUDARSHANCHAUDHARI) · ✉️ [sunny.sudarshan@gmail.com](mailto:sunny.sudarshan@gmail.com)
