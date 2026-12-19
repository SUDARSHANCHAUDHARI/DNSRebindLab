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
python3 lab.py demo               # scripted attack, with and without defenses
python3 lab.py dns                # run only the DNS server
python3 lab.py victim --host-check --token secret   # run only the victim service
python3 -m unittest discover -s tests -p 'test_*.py'
```

The demo needs no root and no network. The lab hostname is `rebind.lab.test`, resolved by the lab's own DNS server only.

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
