# Questions, risks and demo projects

Backup for the [pitch guide](PITCH_GUIDE.md). Read it before the event; you don't need it on stage.

## Repositories for the demo

All are public and weak on purpose, so you can show the results to anyone. Small projects are safer on stage than large ones. Run the one you choose once on the demo laptop first.

| Repository                                                  | What it is                            | Tried with Heimdall                                                                                                           |
| ----------------------------------------------------------- | ------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------- |
| `https://github.com/WithSecureLabs/damn-vulnerable-llm-agent` | Bank chatbot. **Our demo** | Yes, 7 findings in about 1 minute |
| `https://github.com/fportantier/vulpy` | Small Python web app. Backup | Yes, 63 findings |
| `https://github.com/we45/Vulnerable-Flask-App`              | Small Python API                      | No                                                                                                                            |
| `https://github.com/erev0s/VAmPI`                           | Small Python API                      | No                                                                                                                            |
| `https://github.com/adeyosemanputra/pygoat`                 | Medium, covers the OWASP Top 10       | No                                                                                                                            |
| `https://github.com/OWASP/NodeGoat`                         | JavaScript app                        | No                                                                                                                            |

## Questions judges may ask

### Technical

**Is there real AI here, or is it scripted?**
Both. The dashboard demo uses a scripted bot, so it is repeatable. The result on slide 5 used a live model, Qwen2.5 7B, as the shop assistant and to write attack variations. The proposed rules came from a ready-made stand-in in both cases. Connecting a live model for the rules is supported by the code, but we have not measured it.

**How do you know an attack really worked?**
We compare the order and refund records before and after. Ordinary code makes that decision, never a language model.

**How is this different from guardrails such as chat filters?**
They check text. We check the action and the result. They work well together.

**How is it different from Anthropic's Rattle?**
[Rattle](https://github.com/anthropics/rattle) is a programming language that uses maths to prove code is correct. It is a research preview. But correct code can still include a bot that gets tricked by words. We test that part, so the two solve different problems.

**Why not use Claude Security?**
It scans code for weaknesses, checks its findings and suggests fixes. Our code scan overlaps with it and is not our main point. Our main point is testing what a running bot does, then testing the fix.

**How is it different from PyRIT, Garak or Promptfoo?**
Those tools are strong at generating attacks, and we have an optional PyRIT connection. Our focus is the next part: confirm the effect in the records, propose a rule, check that it doesn't block normal requests, and record a decision.

**Isn't 12 of 13 measured on your own test project?**
Yes, and the slide says so. It protects us from breaking something that worked. It does not predict accuracy on other code. The one we missed is a path traversal.

**What about false alarms?**
In the test project, 2 of 15 findings were harmless decoys and 1 was not labelled. On a large project there are many more findings, so we say "possible issues" and sort by severity.

**What if the AI proposes a bad rule?**
It can only fill in approved templates. The rule is checked, re-tested, and then a person decides.

**Can the attacker trick Heimdall itself?**
Scanned code is never run. A model can't approve anything or change a result. Any AI opinion on a finding is only advice.

**Why LangGraph?**
The run must pause for a person and continue later, even after a restart. LangGraph saves that state.

### Data and security

**Does our code leave our computer?**
Not with local scanning. Package names and versions go to the public OSV database. If you turn on a cloud model, only short, masked excerpts are sent, and each call is logged.

**Can someone misuse this to attack others?**
Only the practice shop can be attacked today. The code refuses other targets without written, unexpired permission. There is also a stop switch.

**Is the dashboard secure?**
It is a proof of concept on one laptop. There is no real sign-in yet, so it accepts connections only from the same computer.

### Scale and business

**Does it work on a real project?**
Code scanning does: more than 4,600 files in about 5 minutes on a laptop. Attack testing works only on our practice shop today.

**What is needed to test our agent?**
A test environment, a list of the actions the agent can take, the rules for each action, and read access to the records. Every new agent needs a connector.

**Will five attack types be enough?**
No. They show that the method works. Each customer adds cases for their own actions and rules.

**Who pays, and how much?**
Companies whose agents touch money or personal data. We expect to charge per agent tested. That is an assumption we still have to check with customers.

**Who are your competitors, and why would you win?**
Security testing tools for AI, such as F5 AI Red Team, and chat filters. Some of them also attack, suggest protection rules and show before and after results. Our focus is what the agent actually did: we read the records with ordinary code, test normal requests as well, and tie one person's decision to that evidence.

**What is not finished?**
Real sign-in, hosting, connections to customers' agents, and a live model in the dashboard. Say this plainly. It makes the rest more believable.

## What can go wrong

| Problem                                               | How likely | What to do                                                                                  |
| ----------------------------------------------------- | ---------- | ------------------------------------------------------------------------------------------- |
| "Waiting for the scanner" on screen                   | High       | The second terminal is not running. Start `python -m heimdall worker`                       |
| Checks are skipped                                    | High       | Docker is not running. Start Colima or Docker Desktop at least 5 minutes before             |
| The page doesn't open on another laptop               | Certain    | It is only available on the computer that runs it. Use that computer, or share your screen  |
| No internet at the venue                              | Medium     | Scans need it for rules and package checks. The ShopAssist run does not. Use the saved scan |
| The run is blocked: "waiting for a decision"          | Medium     | Approve or reject the last ShopAssist run first                                             |
| A large scan is slow, or a scanner times out          | Medium     | Don't scan live. Show the saved result                                                      |
| It behaves differently on Windows                     | Medium     | Not fully tested there. Do a full rehearsal on the demo laptop                              |
| Someone asks about a finding you don't know           | Medium     | "It's a possible issue from reading the code. We would check it before acting."             |
| Old history is missing after an update                | Low        | The database layout changed. Run both projects again before the demo                        |
| A real project's weaknesses are shown to the audience | Medium     | Get permission first, or use the `bench/seeded_repo` test project instead                   |

## Checklist for the day

1. Plug in the charger and turn off sleep and notifications.
2. Start Docker, the API and the worker. Open http://localhost:3000.
3. Run ShopAssist once and approve it. Then select the saved bank chatbot scan.
4. Click through all slides once. Export a PDF as a backup.
5. Decide who speaks, who clicks, and who answers technical questions.
