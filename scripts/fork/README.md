# Fork PoC — F1 (updateUserDiscount debt forgiveness)

Runs the exploit end-to-end against a **mainnet fork** of BSC and prints net
profit after gas + flash-loan fee.

```
npm i hardhat ethers
# fork BSC at a recent block on an ARCHIVE rpc (public pruned RPCs give "missing trie node"):
npx hardhat node   # uses hardhat.config.js (blastapi archive endpoint, pinned block)
# in another shell:
node exploit3.js
```

`exploit3.js` is self-collateralised (supply USDT → gUSDT, borrow USDT from the same
market), so profit accounting is single-asset. It sets the debt market's
`totalReserves` (storage slot 13, shared GErc20 impl) to a modeled level to show the
economics, because at the live block every exploitable market has ~0 reserves.

Findings surfaced by the fork that static reads missed:
- `accrueInterest()` calls `oracle.validate(this)` and requires success, so
  gFRAX/gBNBx (dead Chainlink feeds) REVERT on any mint/borrow/repay/redeem —
  the markets are frozen, not just mispriced.
- gBUSD borrow is paused; gBNB is not discount-listed.
- => at the live block F1 nets ~$0. With reserves present it is very profitable:
  $5k reserves -> ~$2,775 net (gas ~$44 @1gwei, flash fee $2-60 on a ~$20k loan).
