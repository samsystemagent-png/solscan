#!/usr/bin/env python3
"""
SolScan v1.0 - Solana Token & Wallet Analyzer
Built by SamTheArchitect

Analyze Solana tokens, wallets, and transactions without external dependencies.
Uses public Solana RPC endpoints.

Features:
- Token metadata lookup
- Wallet balance checker
- Transaction history
- Token holder analysis
- Rug pull risk scoring

Usage:
    python solscan.py token EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v
    python solscan.py wallet 7xKXtg2CW87d97TXJSDpbD5jBkheTqA83TZRuJosgAsU
    python solscan.py tx 5J7v...
    python solscan.py risk <token_address>
"""

import json
import argparse
import urllib.request
import urllib.error
import ssl
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple
import base64
import struct

# ============== Solana RPC ==============

RPC_ENDPOINTS = [
    "https://api.mainnet-beta.solana.com",
    "https://solana-api.projectserum.com",
    "https://rpc.ankr.com/solana",
]

def rpc_call(method: str, params: List, endpoint: str = None) -> Dict:
    """Make Solana JSON-RPC call"""
    if not endpoint:
        endpoint = RPC_ENDPOINTS[0]
    
    payload = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": method,
        "params": params
    }
    
    ctx = ssl.create_default_context()
    req = urllib.request.Request(
        endpoint,
        data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json"}
    )
    
    try:
        with urllib.request.urlopen(req, timeout=30, context=ctx) as resp:
            result = json.loads(resp.read().decode())
            if "error" in result:
                raise Exception(result["error"])
            return result.get("result")
    except urllib.error.HTTPError as e:
        raise Exception(f"RPC error: {e.code}")

# ============== Base58 Encoding ==============

BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

def base58_decode(s: str) -> bytes:
    """Decode base58 string to bytes"""
    num = 0
    for char in s:
        num = num * 58 + BASE58_ALPHABET.index(char)
    
    result = []
    while num > 0:
        num, rem = divmod(num, 256)
        result.append(rem)
    
    # Handle leading zeros
    pad_size = len(s) - len(s.lstrip('1'))
    return bytes(pad_size) + bytes(reversed(result))

def is_valid_address(address: str) -> bool:
    """Validate Solana address format"""
    try:
        if len(address) < 32 or len(address) > 44:
            return False
        decoded = base58_decode(address)
        return len(decoded) == 32
    except:
        return False

# ============== Token Analysis ==============

# Known token program IDs
TOKEN_PROGRAM_ID = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"
TOKEN_2022_PROGRAM_ID = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb"
METAPLEX_PROGRAM_ID = "metaqbxxUerdq28cj1RbAWkYQm3ybzjb6a8bt518x1s"

# Known tokens (for quick lookup)
KNOWN_TOKENS = {
    "So11111111111111111111111111111111111111112": {"symbol": "SOL", "name": "Wrapped SOL", "decimals": 9},
    "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v": {"symbol": "USDC", "name": "USD Coin", "decimals": 6},
    "Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB": {"symbol": "USDT", "name": "Tether USD", "decimals": 6},
    "7vfCXTUXx5WJV5JADk17DUJ4ksgau7utNKj4b963voxs": {"symbol": "ETH", "name": "Wrapped Ether", "decimals": 8},
    "mSoLzYCxHdYgdzU16g5QSh3i5K3z3KZK7ytfqcJm7So": {"symbol": "mSOL", "name": "Marinade staked SOL", "decimals": 9},
    "DezXAZ8z7PnrnRJjz3wXBoRgixCa6xjnB7YaB1pPB263": {"symbol": "BONK", "name": "Bonk", "decimals": 5},
}

def get_account_info(address: str) -> Dict:
    """Get account info from Solana"""
    result = rpc_call("getAccountInfo", [address, {"encoding": "jsonParsed"}])
    return result

def get_token_supply(mint: str) -> Dict:
    """Get token supply info"""
    result = rpc_call("getTokenSupply", [mint])
    return result

def get_token_accounts_by_owner(owner: str) -> List[Dict]:
    """Get all token accounts owned by a wallet"""
    result = rpc_call("getTokenAccountsByOwner", [
        owner,
        {"programId": TOKEN_PROGRAM_ID},
        {"encoding": "jsonParsed"}
    ])
    return result.get("value", [])

def get_balance(address: str) -> int:
    """Get SOL balance in lamports"""
    result = rpc_call("getBalance", [address])
    return result.get("value", 0)

def get_signatures(address: str, limit: int = 10) -> List[Dict]:
    """Get recent transaction signatures"""
    result = rpc_call("getSignaturesForAddress", [address, {"limit": limit}])
    return result or []

def get_transaction(signature: str) -> Dict:
    """Get transaction details"""
    result = rpc_call("getTransaction", [signature, {"encoding": "jsonParsed", "maxSupportedTransactionVersion": 0}])
    return result

# ============== Risk Analysis ==============

def calculate_risk_score(token_address: str) -> Dict:
    """Calculate rug pull risk score for a token"""
    risks = []
    score = 0
    
    try:
        # Get token info
        account_info = get_account_info(token_address)
        if not account_info:
            return {"score": 100, "risks": ["Token not found"], "safe": False}
        
        supply_info = get_token_supply(token_address)
        
        # Check 1: Is it a known token?
        if token_address in KNOWN_TOKENS:
            return {
                "score": 0,
                "risks": [],
                "safe": True,
                "note": f"Known token: {KNOWN_TOKENS[token_address]['name']}"
            }
        
        # Check 2: Token age (via first transaction)
        signatures = get_signatures(token_address, 1)
        if signatures:
            first_tx_time = signatures[0].get("blockTime", 0)
            age_days = (datetime.now(timezone.utc).timestamp() - first_tx_time) / 86400 if first_tx_time else 0
            
            if age_days < 1:
                risks.append("Very new token (< 1 day)")
                score += 30
            elif age_days < 7:
                risks.append("New token (< 7 days)")
                score += 15
            elif age_days < 30:
                risks.append("Recent token (< 30 days)")
                score += 5
        
        # Check 3: Supply concentration
        # (Would need to check largest holders - simplified here)
        if supply_info:
            supply = float(supply_info.get("value", {}).get("uiAmount", 0))
            if supply == 0:
                risks.append("Zero supply")
                score += 50
            elif supply < 1000:
                risks.append("Very low supply")
                score += 20
        
        # Check 4: Mint authority
        account_data = account_info.get("value", {}).get("data", {})
        if isinstance(account_data, dict):
            parsed = account_data.get("parsed", {}).get("info", {})
            if parsed.get("mintAuthority"):
                risks.append("Mint authority not revoked (can mint more)")
                score += 25
            if parsed.get("freezeAuthority"):
                risks.append("Freeze authority enabled (can freeze accounts)")
                score += 20
        
        # Normalize score
        score = min(score, 100)
        
        return {
            "score": score,
            "risks": risks,
            "safe": score < 30,
            "rating": "Low Risk" if score < 30 else "Medium Risk" if score < 60 else "High Risk"
        }
        
    except Exception as e:
        return {"score": 100, "risks": [str(e)], "safe": False}

# ============== Formatters ==============

def format_sol(lamports: int) -> str:
    """Format lamports as SOL"""
    return f"{lamports / 1e9:.4f} SOL"

def format_token(amount: float, decimals: int = 9) -> str:
    """Format token amount"""
    if amount > 1e9:
        return f"{amount/1e9:.2f}B"
    elif amount > 1e6:
        return f"{amount/1e6:.2f}M"
    elif amount > 1e3:
        return f"{amount/1e3:.2f}K"
    return f"{amount:.4f}"

# ============== CLI Commands ==============

def cmd_token(address: str):
    """Analyze a token"""
    print(f"\n🔍 Analyzing token: {address[:8]}...{address[-8:]}")
    print("=" * 60)
    
    # Known token shortcut
    if address in KNOWN_TOKENS:
        info = KNOWN_TOKENS[address]
        print(f"  Name:     {info['name']}")
        print(f"  Symbol:   {info['symbol']}")
        print(f"  Decimals: {info['decimals']}")
        print(f"  Status:   ✅ Verified (well-known token)")
        print()
        return
    
    # Get supply
    try:
        supply = get_token_supply(address)
        if supply:
            ui_amount = supply.get("value", {}).get("uiAmountString", "0")
            decimals = supply.get("value", {}).get("decimals", 0)
            print(f"  Supply:   {ui_amount}")
            print(f"  Decimals: {decimals}")
    except Exception as e:
        print(f"  Error getting supply: {e}")
    
    # Get account info
    try:
        info = get_account_info(address)
        if info and info.get("value"):
            data = info["value"].get("data", {})
            if isinstance(data, dict):
                parsed = data.get("parsed", {}).get("info", {})
                mint_auth = parsed.get("mintAuthority")
                freeze_auth = parsed.get("freezeAuthority")
                print(f"  Mint Auth:   {'⚠️  Active' if mint_auth else '✅ Revoked'}")
                print(f"  Freeze Auth: {'⚠️  Active' if freeze_auth else '✅ Revoked'}")
    except Exception as e:
        print(f"  Error: {e}")
    
    print()

def cmd_wallet(address: str):
    """Analyze a wallet"""
    print(f"\n👛 Analyzing wallet: {address[:8]}...{address[-8:]}")
    print("=" * 60)
    
    # SOL balance
    try:
        balance = get_balance(address)
        print(f"  SOL Balance: {format_sol(balance)}")
    except Exception as e:
        print(f"  Error getting balance: {e}")
    
    # Token holdings
    try:
        tokens = get_token_accounts_by_owner(address)
        if tokens:
            print(f"\n  Token Holdings ({len(tokens)}):")
            for t in tokens[:10]:  # Show first 10
                info = t.get("account", {}).get("data", {}).get("parsed", {}).get("info", {})
                mint = info.get("mint", "")
                amount = info.get("tokenAmount", {}).get("uiAmountString", "0")
                
                # Check if known token
                if mint in KNOWN_TOKENS:
                    symbol = KNOWN_TOKENS[mint]["symbol"]
                else:
                    symbol = mint[:8] + "..."
                
                print(f"    {symbol:10} {amount}")
    except Exception as e:
        print(f"  Error getting tokens: {e}")
    
    print()

def cmd_risk(address: str):
    """Analyze token risk"""
    print(f"\n⚠️  Risk Analysis: {address[:8]}...{address[-8:]}")
    print("=" * 60)
    
    result = calculate_risk_score(address)
    
    score = result["score"]
    rating = result.get("rating", "Unknown")
    
    # Visual risk bar
    bar_filled = int(score / 10)
    bar = "█" * bar_filled + "░" * (10 - bar_filled)
    
    print(f"\n  Risk Score: {score}/100 [{bar}]")
    print(f"  Rating:     {rating}")
    
    if result.get("note"):
        print(f"  Note:       {result['note']}")
    
    if result["risks"]:
        print(f"\n  Risk Factors:")
        for risk in result["risks"]:
            print(f"    ⚠️  {risk}")
    else:
        print(f"\n  ✅ No significant risks detected")
    
    print()

def cmd_tx(signature: str):
    """Analyze a transaction"""
    print(f"\n📝 Transaction: {signature[:16]}...")
    print("=" * 60)
    
    try:
        tx = get_transaction(signature)
        if not tx:
            print("  Transaction not found")
            return
        
        block_time = tx.get("blockTime", 0)
        if block_time:
            dt = datetime.fromtimestamp(block_time, timezone.utc)
            print(f"  Time:   {dt.strftime('%Y-%m-%d %H:%M:%S UTC')}")
        
        slot = tx.get("slot", 0)
        print(f"  Slot:   {slot}")
        
        meta = tx.get("meta", {})
        fee = meta.get("fee", 0)
        print(f"  Fee:    {format_sol(fee)}")
        
        err = meta.get("err")
        print(f"  Status: {'❌ Failed' if err else '✅ Success'}")
        
    except Exception as e:
        print(f"  Error: {e}")
    
    print()

# ============== Main ==============

def main():
    parser = argparse.ArgumentParser(description="SolScan - Solana Token & Wallet Analyzer")
    subparsers = parser.add_subparsers(dest="command")
    
    # Token command
    token_p = subparsers.add_parser("token", help="Analyze a token")
    token_p.add_argument("address", help="Token mint address")
    
    # Wallet command
    wallet_p = subparsers.add_parser("wallet", help="Analyze a wallet")
    wallet_p.add_argument("address", help="Wallet address")
    
    # Risk command
    risk_p = subparsers.add_parser("risk", help="Analyze token risk")
    risk_p.add_argument("address", help="Token mint address")
    
    # Transaction command
    tx_p = subparsers.add_parser("tx", help="Analyze a transaction")
    tx_p.add_argument("signature", help="Transaction signature")
    
    args = parser.parse_args()
    
    if args.command == "token":
        if not is_valid_address(args.address):
            print("Invalid Solana address")
            return
        cmd_token(args.address)
    
    elif args.command == "wallet":
        if not is_valid_address(args.address):
            print("Invalid Solana address")
            return
        cmd_wallet(args.address)
    
    elif args.command == "risk":
        if not is_valid_address(args.address):
            print("Invalid Solana address")
            return
        cmd_risk(args.address)
    
    elif args.command == "tx":
        cmd_tx(args.signature)
    
    else:
        parser.print_help()

if __name__ == "__main__":
    main()
