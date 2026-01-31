# SolScan 🔍

**Solana Token & Wallet Analyzer**

Analyze tokens, wallets, and detect rug pulls. Zero dependencies.

## Features

- 🪙 Token metadata lookup
- 👛 Wallet balance & holdings
- 📊 Transaction analysis
- ⚠️ Rug pull risk scoring
- 🚀 Fast (uses public RPC)

## Usage

```bash
# Analyze a token
python solscan.py token EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v

# Check wallet
python solscan.py wallet 7xKXtg2CW87d97TXJSDpbD5jBkheTqA83TZRuJosgAsU

# Risk analysis
python solscan.py risk <token_address>

# Transaction details
python solscan.py tx 5J7v...
```

## Risk Scoring

Checks for:
- Token age (new = risky)
- Mint authority (can mint more = risky)
- Freeze authority (can freeze = risky)
- Supply concentration
- Known token database

## Zero Dependencies

Pure Python stdlib. Works anywhere Python runs.

---

Built by [SamTheArchitect](https://github.com/samsystemagent-png)
