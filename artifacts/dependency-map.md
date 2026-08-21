# Dependency map (write → read edge list)

Only value-critical state is listed. "Composes?" = can an unprivileged actor reach
the writer before the reader to move value.

| state | written by | read by | composes? |
|-------|-----------|---------|-----------|
| `oracle.prices[symbolHash]` (stored price) | `validate()` (UNISWAP: pool TWAP, no anchor; REPORTER: Chainlink if ±15% of TWAP; CHAINLINK: Chainlink direct), `pokeFailedOverPrice()` (failover only) | `getUnderlyingPrice()` → comptroller liquidity/seize, `PlanetDiscount.returnBorrowerStakedAsset` | **Only for UNISWAP markets, and inert:** gAQUA/gGAMMA have CF=0 & borrows=0, so the value they price is 0. REPORTER bounded to Chainlink±15%. CHAINLINK feeds dead (frozen). |
| `oracle.newObservations/oldObservations` | `pokeWindowValues()` inside `validate` | TWAP in `fetchAnchorPrice` | Window ≥ anchorPeriod (1800s); counterfactual blocks same-tx spot. Not single-tx movable. |
| `accountBorrows[u].principal` (debt) | `borrowFresh` (+Y), `repayBorrowFresh` (−), `liquidateBorrow`, **`changeUserBorrowDiscountInternal` (−newDiscount)** | `borrowBalanceStored` → liquidity check, liquidation | **YES — F1.** `updateUserDiscount` (public) writes it *down*; `borrowFresh` writes it *up* but does NOT update the discount snapshot, so the gap `currentBal−lastGiven` includes fresh borrows. |
| `totalReserves` | `accrueInterest` (+), `_addReserves` (+), `_reduceReserves` (admin −), **`changeUserBorrowDiscount` (−newDiscount)** | F1 bound: `totalReserves−newDiscount` underflow-reverts | **YES — caps F1 per market at `totalReserves`.** |
| `totalBorrows` | `borrowFresh` (+), `repay` (−), **`changeUserBorrowDiscount` (−newDiscount)** | interest model, liquidity | Reduced for free by F1 alongside principal. |
| `PlanetDiscount.borrowDiscountSnap[m][u].lastBorrowAmountDiscountGiven` | **only** `updateUserDiscount`/`updateDiscountForAll` (→`changeUserBorrowDiscount`, `changeLastBorrowAmountDiscountGiven`) — **never `borrow`/`repay`** | `changeUserBorrowDiscount` (`interest = currentBal − lastGiven`) | **Root of F1:** the writer set that *should* track every borrow does not. |
| `PlanetDiscount.isMarketListed[m]` | admin `listMarket/deListMarket` | `changeUserBorrowDiscount` (no-op if false) | Admin-gated; all ERC20 borrow markets currently listed → F1 enabled. |
| `markets[g].collateralFactorMantissa` | admin `_setCollateralFactor` | liquidity calc | Admin-gated. **=0 for gAQUA/gGAMMA is what closes the oracle path (C1).** |
| pair reserves (AQUA/WBNB, GAMMA/WBNB) | any swap/mint/burn | `currentCumulativePrices` in `validate` | Cheap to move (<$25k pools) but inert while CF=0. |

## Compositions examined
1. **borrow → updateUserDiscount** (writer of principal-up composed with writer of
   principal-down that misreads the gap): **exploitable = F1.** Verified live.
2. **swap pool → validate** (writer of reserves composed with TWAP reader):
   blocked in one tx by the counterfactual; inert anyway (CF=0). → C1.
3. **updateUserDiscount → borrow** (freed liquidity reused): the freed-liquidity
   leg of F1; lets freed capacity spill into non-discount markets (e.g. gBNB) as
   bad debt, bounded by Σ discount-market reserves.
4. **repay → updateUserDiscount** (does repay leave a stale high snapshot?): guarded
   — `changeUserBorrowDiscount` caps `lastGiven` to `currentBal` first, so a
   repayment cannot manufacture a negative-interest discount. Not exploitable.
5. **validate(gGAMMA_i6) vs validate(gGAMMA_i12)** (shared symbolHash/price slot):
   same asset, same stored slot; no divergence. Not exploitable.
6. **liquidateCalculateSeizeTokens** with manipulated collateral price: needs a
   victim holding the manipulated asset while underwater; gAQUA/gGAMMA give no
   borrowing power (CF=0), so no such victim arises. Not exploitable.
