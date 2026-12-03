// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// @title QuantumLens
/// @notice Never deployed. /api/quantum runs its creation code in eth_call (a deployless read): the constructor
///         returns, for each address given, its balance, its code size and whether that code is an EIP-7702
///         delegation (0xef0100 || target). One call instead of three per address.
/// @dev Output: 96 bytes per address, in order: uint256 balance, uint256 codeSize, uint256 delegated (0 or 1).
contract QuantumLens {
    constructor(address[] memory accounts) {
        uint256 n = accounts.length;
        bytes memory out = new bytes(n * 96);
        for (uint256 i; i < n; ++i) {
            address a = accounts[i];
            uint256 bal = a.balance;
            uint256 size;
            uint256 delegated;
            assembly {
                size := extcodesize(a)
                if eq(size, 23) {
                    let p := mload(0x40)
                    extcodecopy(a, p, 0, 3)
                    if eq(shr(232, mload(p)), 0xef0100) { delegated := 1 }
                }
                let at := add(add(out, 32), mul(i, 96))
                mstore(at, bal)
                mstore(add(at, 32), size)
                mstore(add(at, 64), delegated)
            }
        }
        assembly {
            return(add(out, 32), mload(out))
        }
    }
}
