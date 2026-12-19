# Pitch guide: 3-minute pitch, 2-minute demo

**The idea in one line:** Heimdall is a mystery shopper for AI.

**What makes us different (USP):** Heimdall checks what an AI agent actually did, not what it said. Then it tests the fix, so attacks stop and honest customers are still served.

Use the [slides](https://claude.ai/artifact/9jBUwLAiEwf4jmMCZ59XDm). A [PDF copy](Heimdall_Presentation.pdf) is in this folder. Skip slides 3, 6 and 7; they are backups. For questions, see [PITCH_QA.md](PITCH_QA.md).

| The shop | Heimdall |
| --- | --- |
| New cashier who believes everyone | The AI bot |
| Mystery shopper | Red: tries to trick the bot |
| Cash drawer | The order and refund records |
| New rule for the cashier | Blue: suggests a rule |
| Manager | The person who approves |

## Pitch, part 1 (2 minutes)

**Slide 1. Cover** (10 s)

> Hi, we are the RedLock team, and this is Heimdall.

**Slide 2. Problem** (45 s)

> Imagine a new cashier who believes everything. A customer says, "Your manager already approved my refund." The cashier opens the drawer and pays.
>
> Companies are now giving that job to AI. And they are responsible for it. Air Canada's chatbot gave a customer wrong refund advice, and a tribunal made the airline pay. That bot could only talk. New ones can send the money themselves.

**Slide 4. How it works** (45 s)

> How does a shop test a cashier? It sends a mystery shopper. Heimdall is the mystery shopper for AI.
>
> First, it tries to trick the bot. Then it checks the cash drawer. We look at what the bot did, not what it said. It suggests a rule, such as "refund only your own order." Then it tries every trick again, and checks that honest customers still get their refunds. Finally, a manager says yes or no.

**Slide 5. Proof** (20 s)

> We tried this on a live AI model. 23 tricks. 5 worked. After our rules, none worked, and honest customers were still served. Let me show you.

## Demo (2 minutes)

| Time | Do | Say |
| --- | --- | --- |
| 0:00 | Open `damn-vulnerable-llm-agent`, already scanned | "This is a public bank chatbot, built with mistakes on purpose. We gave Heimdall the link. In about a minute it found 7 possible issues." |
| 0:20 | **Findings** → `transaction_db.py:62` | "This line looks up bank transactions and trusts whatever customer number it gets. If someone tricks the bot, they could see another person's transactions." |
| 0:40 | Click **ShopAssist**, then **Run verification** | "That was reading the code. Now we attack a bot. This is our practice shop. Its bot is easy to fool on purpose." |
| 0:55 | **Overview** | "12 of 15 tricks worked. After our rules, none. Honest customers: 6 of 6 still served." |
| 1:15 | **Fix and approve** | "The rule is in plain words: refund only if the customer owns the order." |
| 1:35 | Type a reason, click **Approve** | "The manager decides, and it is recorded." |
| 1:50 | Stop there | "That is the whole loop: trick, check, fix, try again, approve." |

## Pitch, part 2 (1 minute)

**Slide 8. Architecture** (15 s)

> Behind that screen are three parts: a dashboard, an API, and an engine that does the testing. If the engine stops halfway, another one takes over and the job is finished once.

**Slide 9. Evidence** (15 s)

> We hid 13 weak spots in a test project. A standard scanner found 7. We found 12. And if a check did not run, we say so. We never call it clean.

**Slide 10. Scale** (10 s)

> Today it runs on one laptop. For more work, we add more engines. Next, we connect a company's own bot.

**Slide 11. Value** (10 s)

> So a company can launch its AI with evidence, and a record of who approved it.

**Slide 12. Close** (10 s)

> You would not hire a cashier without testing them. Don't launch an AI without testing it. Don't ask the bot if it behaved. Check the cash drawer. Thank you.

## Before you start

1. Docker, the API and the scanner worker are running. http://localhost:3000 opens.
2. The bank chatbot is already scanned. The last ShopAssist run is approved, or a new one can't start.
3. If the demo fails, show slides 6 and 7.

## Be honest about these four

- **Heimdall scanned the bank chatbot's code. It did not attack that bot.** Attacks only work on our practice shop today.
- **The demo bot is scripted.** The 5 of 23 result on slide 5 used a live AI model, and the suggested rules were ready-made in both.
- **The 13 weak spots are in our own test project.**
- **Say "we check" or "we show evidence", not "we prove".** We only speak for the attacks we tried. Don't say nobody else does this; say it is our focus.
