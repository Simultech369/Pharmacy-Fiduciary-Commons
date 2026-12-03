// SPDX-License-Identifier: MIT
pragma solidity 0.8.20;

import { ERC20 } from "@openzeppelin/contracts/token/ERC20/ERC20.sol";

/**
 * @notice Simulates a centralized fiat-backed stablecoin (such as USDC) whose issuer
 *         can freeze/blacklist arbitrary addresses on transfer/transferFrom.
 */
contract MockBlacklistableERC20 is ERC20 {
    error BlacklistedAccount(address account);

    uint8 private immutable _tokenDecimals;
    mapping(address => bool) public blacklisted;

    constructor(string memory name_, string memory symbol_, uint8 decimals_) ERC20(name_, symbol_) {
        _tokenDecimals = decimals_;
    }

    function decimals() public view override returns (uint8) {
        return _tokenDecimals;
    }

    function setBlacklisted(address account, bool status) external {
        blacklisted[account] = status;
    }

    function mint(address to, uint256 amount) external {
        _mint(to, amount);
    }

    function _beforeTokenTransfer(address from, address to, uint256 amount) internal view override {
        amount;
        if (blacklisted[from]) revert BlacklistedAccount(from);
        if (blacklisted[to]) revert BlacklistedAccount(to);
    }
}
