const { ethers } = require("ethers");
const provider = new ethers.JsonRpcProvider("http://127.0.0.1:8545");

const A = {
  comptroller: "0x1e0c9d09f9995b95ec4175aaa18b49f49f6165a3",
  oracle:      "0xe235ee21299b232b13e9a119e553cc5d8a56cd0c",
  discount:    "0x9de8ca4129d5dd4f540e64c25ac61e55ea429589",
  gFRAX:       "0xc73009ceecf7a11da93d1472211486bb883beb40",
  FRAX:        "0x90c97f71e18723b0cf0dfa30ee176ab653e89f40",
  gGAMMA:      "0xcd221e1504442671671d3330cb8e916a5edc3fc7",
  GAMMA:       "0xb3cb6d2f8f2fde203a022201c81a96c167607f15",
};

const ERC20 = ["function balanceOf(address) view returns (uint256)",
  "function approve(address,uint256) returns (bool)",
  "function transfer(address,uint256) returns (bool)",
  "function decimals() view returns (uint8)"];
const GTOKEN = [
  "function mint(uint256) returns (uint256)",
  "function borrow(uint256) returns (uint256)",
  "function repayBorrow(uint256) returns (uint256)",
  "function redeem(uint256) returns (uint256)",
  "function redeemUnderlying(uint256) returns (uint256)",
  "function balanceOf(address) view returns (uint256)",
  "function borrowBalanceStored(address) view returns (uint256)",
  "function updateUserDiscount(address)",
  "function getCash() view returns (uint256)",
  "function totalReserves() view returns (uint256)",
  "function totalBorrows() view returns (uint256)"];
const COMPT = ["function enterMarkets(address[]) returns (uint256[])",
  "function getAccountLiquidity(address) view returns (uint256,uint256,uint256)"];
const DISC = ["function returnDiscountPercentage(address) view returns (uint256)"];

// find ERC20 balanceOf mapping slot and set balance via hardhat_setStorageAt
async function dealToken(token, holder, amount, maxSlot=60) {
  const erc = new ethers.Contract(token, ERC20, provider);
  const before = await erc.balanceOf(holder);
  for (let slot=0; slot<maxSlot; slot++) {
    const key = ethers.keccak256(ethers.AbiCoder.defaultAbiCoder().encode(["address","uint256"],[holder,slot]));
    const orig = await provider.send("eth_getStorageAt",[token,key,"latest"]);
    const val = ethers.zeroPadValue(ethers.toBeHex(amount),32);
    await provider.send("hardhat_setStorageAt",[token,key,val]);
    const now = await erc.balanceOf(holder);
    if (now === amount) return slot;
    await provider.send("hardhat_setStorageAt",[token,key,orig]); // revert
  }
  throw new Error("balance slot not found for "+token);
}
async function setBNB(addr, wei){ await provider.send("hardhat_setBalance",[addr, ethers.toBeHex(wei)]); }
async function impersonate(addr){ await provider.send("hardhat_impersonateAccount",[addr]); return await provider.getSigner(addr); }

module.exports = { ethers, provider, A, ERC20, GTOKEN, COMPT, DISC, dealToken, setBNB, impersonate };
