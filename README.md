# W-TVC: checking open-model providers from the outside, and what it taught me

W-TVC is an open research record. In 2026 I ran over 200 GPU experiments to find out whether a buyer can check, from the outside, that an AI provider serves the open model it advertises: the right weights, at the right precision, without a hidden system prompt. This repository holds the protocol I built to make those checks accountable, the published references, and the tools anyone can use to recheck them.

The short version of what I learned:
- **Outside checks can raise suspicion, but they can't prove anything.** Statistical tests on a provider's answers caught swapped models, changed settings and 4-bit copies. They missed near-identical 8-bit copies. They stopped working once a provider could recognise the test questions. And they flag honest setups some of the time.
- **The accountability scaffolding works, and it carries over.** Signed references, commitments, Bitcoin timestamps and test questions drawn by a public formula make the *checker* checkable: anyone can confirm what was run, when, and that nothing was edited afterwards. That part doesn't depend on statistics. It applies just as well when the evidence inside is a cryptographic proof.

Everything here is MIT-licensed. Nothing in it depends on a commercial service.

## What's in this repository
- `tvc`, a Rust command-line tool with BIP-340 signing, an append-only hash-chained ledger, salted commitments with Merkle reveals, test draws by Fiat-Shamir, and OpenTimestamps anchoring to Bitcoin.
- Published references for Qwen2.5-0.5B-Instruct and Qwen2.5-7B-Instruct, with calibrations and two demo audits. The ledger is anchored in Bitcoin blocks 969564 to 969658.
- The protocol documents and specification (`docs/`).

No real provider has been checked in this ledger. The demo audits use stored GPU runs that stand in for providers, and they say so.

A [10-minute walkthrough](docs/demo-walkthrough.md) runs every existing check from a fresh clone.

## The question
Providers sell access to open models by name, and some may serve a cheaper model or a 4-bit copy under that name. On 5 May 2026 a strict client caught a private-inference gateway answering as `Qwen/Qwen3.5-122B-A10B` while billing for `deepseek-ai/DeepSeek-V3.1` ([awesome-private-inference](https://github.com/amiller/awesome-private-inference)).

The way to catch this from outside is to compare the endpoint with reference answers from running the real model yourself. But then every verdict rests on the reference, and a flagged provider can fairly ask:

1. Which weights did you run?
2. How did you run them?
3. Which questions did you use, and what did your model say?
4. Did you change your reference after you saw my output?
5. My setup is honest but different from yours. Why should your setups define "normal"?

W-TVC answers the first four with things a third party can recompute. The fifth is the open honest set ([`docs/open-honest-set.md`](docs/open-honest-set.md)), designed but not built.

## How a check works

```mermaid
flowchart LR
  HF["Official weights<br/>Hugging Face"] --> REF["Reference run<br/>sealed questions"]
  REF --> RULER["The ruler<br/>every reference answer"]
  HON["Honest setups<br/>same weights, other engines,<br/>GPUs, settings"] --> MA["Mini-audits<br/>compare 20 answers per question<br/>with the ruler, 200 times"]
  FAKE["Known fakes<br/>FP8, 4-bit, smaller model,<br/>hidden prompt"] --> MA
  PROV["Provider endpoint"] --> MA
  RULER --> MA
  MA --> LINE["Threshold<br/>95% of honest mini-audits below"]
  MA --> VERDICT["Verdict<br/>altered if 90% or more of the<br/>provider's mini-audits are past it"]
  LINE --> VERDICT
  LINE & VERDICT --> LED[("Public ledger<br/>signed, timestamped in Bitcoin")]
```

- **The reference** decides what everything is measured against.
- **The honest setups** decide how much difference is normal: the same weights on different engines, engine versions, GPUs and options.
- **The known fakes** show what the threshold catches and what it misses. The calibration publishes both.
- **The provider** is only judged. It never moves the threshold.

A flag means the endpoint is outside everything honest setups produced. A pass means no detectable difference, which isn't proof the endpoint is genuine. The full walkthrough is in [`docs/how-it-works.md`](docs/how-it-works.md).

## What the experiments showed
All runs were on my own GPUs (NVIDIA L4, A100 and H100) with vLLM and SGLang, against my own deployments. No third-party provider was tested.

**Across 14 open models** (October 2026, 20 answers per question):

| Model | Honest setups that passed | Altered copies caught | Missed |
| --- | --- | --- | --- |
| Gemma-4-26B-A4B | 23 of 23 (vLLM 0.30 to 0.32, SGLang 0.5.21 and 0.5.22, A100 and H100) | 11 of 11: FP8 on both GPUs and engines, 4-bit, smaller model, thinking on, two hidden system prompts | none |
| Gemma-4-31B | 16 of 16 | 4 of 5: two model swaps, thinking on, Google's 4-bit | FP8 |
| Qwen3.6-35B-A3B | 13 of 13 | 5 of 7: uncensored copy, previous generation, AWQ 4-bit, system prompt, thinking on | GPTQ 4-bit, FP8 KV cache |

With 5 answers per question, FP8 and most 4-bit copies pass.

**Qwen2.5-7B-Instruct on an L4**, run as an [OpenResearch](https://github.com/alphaXiv/OpenResearch) experiment tree, one git branch per question. Each test follows a published method: prompt-token counts (AgentProv, arXiv 2609.00052), answer distributions (One Token Is Enough, arXiv 2607.10252), rank uniformity (RUT, arXiv 2506.06975), kernel two-sample tests (MET, arXiv 2410.20247) and random-generation probes (IRIS, arXiv 2607.20860).
- **Batch effects are real.** With vLLM's default kernels, 12 of 32 greedy answers changed depending on what else was in the batch. With batch-invariant kernels, 32 of 32 stayed the same, at 5-8% lower throughput.
- **Plain p-values flag every honest variant.** With a plain p-value, MET flags all five honest variants (p = 0.001). With a threshold taken from honest variants, they're flagged 6-10% of the time.
- **What's caught and what isn't.** A 4-bit AWQ copy, Qwen2.5-3B and Qwen2-7B are flagged by every test down to 5 samples per prompt. Online fp8 is flagged 95% of the time at 10 samples. An 8-bit weight-only copy (GPTQ int8) isn't flagged by anything.
- **Routing.** Routing 10% of answers to a different model is caught. Routing to a 4-bit copy needs about 20% before it's caught reliably.

**Later experiments in the same series:**
- Thresholds set on one set of questions roughly doubled false alarms on new questions.
- A provider that knew the questions passed 90-95% of audits while serving a 4-bit copy to everyone else, at about 1% of normal traffic going to the real model.

These limits are why I stopped treating statistics as the answer.

## Where this goes next
The scaffolding here (signed references, commitments, public draws, Bitcoin timestamps, a verifier anyone can run) is the part worth keeping. The evidence inside it should become a proof instead of a statistic: provider-signed answers, commit-and-spot-check schemes and zero-knowledge proofs of inference. Those are now practical enough to test seriously. My next work follows that direction for AI agents in the Bitcoin ecosystem.

## Try it
Five commands, from the repository root. None needs a GPU, and only the last two touch the network.

```bash
cargo test --workspace

# The whole story offline, ending with five cheating attempts that get refused.
cargo run --release --bin tvc -- demo

# Check the published reference as an outsider would.
cargo run --release --bin tvc -- verify-reference --registry reference/registry.jsonl \
  --profile ef0b8e428ac37ed8b83fdbab395be33ee5cbafc8d8ac38251d220bf643f17f56 \
  --publisher 8f738e4f8e4b3ce2b820dcc9cea88635f0992a56f23eccbc4b5a8d968db421cd

# Compare the published Qwen manifest with Hugging Face, without downloading the weights.
cargo run --release --bin tvc -- check-hf \
  --manifest reference/objects/3f976cbf5f3e4ad9b15f23c1a16987851be036b2179d1025e983f4c68b2cf82c.json

# Ask the calendar whether the ledger head has reached a Bitcoin block yet.
cargo run --release --bin tvc -- verify-anchor --registry reference/registry.jsonl
```

`verify-reference` prints its checks by name and exits non-zero on the first class of failure: 2 ledger, 3 signature, 4 document, 5 weights on disk, 6 anchor. [`docs/verify-yourself.md`](docs/verify-yourself.md) walks through every claim with commands you can paste.

## What the ledger publishes
A reference is a set of signed documents, each naming the ones it builds on by SHA-256. Records go in an append-only, hash-chained ledger (`registry.jsonl`), and the documents sit beside it as `objects/<sha256>.json`. The ledger head is submitted to the OpenTimestamps calendars and ends up in a Bitcoin block. Every proof is kept in `anchors/`.

| The provider asks | What answers it | How anyone checks |
|---|---|---|
| Which weights? | the weights manifest | `tvc check-hf` compares it with the SHA-256 Hugging Face publishes for every large file; `tvc verify-dir` re-hashes a local copy. |
| How were they run? | the setup record | It can't be changed after publication. It's the publisher's own description, and it says so. |
| Which prompts, which answers? | the run record's two roots | `tvc reveal` opens a disputed prompt with a Merkle proof; `tvc verify-reveal` confirms it was in the set at publication. |
| Changed afterwards? | ledger order and the Bitcoin timestamp | A record can only cite records already in the ledger, and the anchored head dates it. |
| Were the thresholds fair, and set first? | the calibration | Built from honest variants of the same weights, with their false-positive rate. `tvc verify-audit` checks it was anchored before the audit. |
| Did you pick prompts to make me look bad? | the audit's draws | Indices re-derive from the sealed pool, the endpoint and the date. `tvc verify-audit` recomputes them, and the verdict. |

The prompts stay sealed on purpose: if they were public, a provider could recognise them. The experiments above show that sealing isn't enough either, which is part of what I learned.

## What a check proves, and what it doesn't
A passing `verify-reference` means every document in the chain is signed by the key you pinned, hashes to the signed digest, cites what its claim says, used the named weights, and (if anchored) was in the ledger before the timestamp.

It doesn't mean the setup ran as described (that's the publisher's word, fixed so you can re-run it), that the outputs came from the model (they're what the publisher says the model said), or that the Bitcoin block is real (`verify-anchor` prints the block; you finish the check on any explorer).

## Why Bitcoin
The timestamp answers the fourth question: did the checker change its reference after seeing a provider's output? Signatures can't answer that, because the checker holds the key. It takes a party the checker doesn't control to say "this existed by then". OpenTimestamps puts the commitment in a Bitcoin block for free, with no account.

## Commands

| Command | What it does |
|---|---|
| `manifest` | Hash every file in a model directory into a weights manifest. |
| `verify-dir` | Check that a directory holds exactly the files a manifest lists. |
| `check-hf` | Compare a manifest with Hugging Face at its pinned commit. |
| `commit-items` | Commit to a JSONL file of secret items with fresh salts. |
| `reveal`, `verify-reveal` | Open one committed item with its proof, and check it. |
| `publish`, `show` | Sign a document into the ledger, and print one back. |
| `verify-reference` | Check a profile and everything it cites, check by check. |
| `audit-draw` | Print the question indices an audit must use from a battery. |
| `verify-audit` | Check an audit: calibration first, questions not picked, verdict follows from the numbers. |
| `anchor`, `verify-anchor` | Timestamp the ledger head, and follow the proofs to a Bitcoin block. |
| `audit` | Re-derive every digest in the ledger and list its records. |
| `keygen` | Generate a signing key. |
| `demo` | All of the above, offline, with the cheating attempts at the end. |

The record formats, canonical JSON rules and signing domains are in [`docs/spec.md`](docs/spec.md).

## History
This repository started as the protocol for a commercial gateway prototype. It is now kept as an open research record of the experiments and their lessons. Earlier README versions in the git history describe that prototype's certificates, receipts and payment design, which were never built.

## License
MIT. See [LICENSE](LICENSE).
