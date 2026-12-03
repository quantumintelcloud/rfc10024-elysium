// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {Rfc10024} from "../src/Rfc10024.sol";

contract Refuser {
    receive() external payable {
        revert("no");
    }
}

contract Reenter {
    Rfc10024 internal immutable r;
    bytes internal env;
    uint256 public hits;

    constructor(Rfc10024 _r, bytes memory _env) {
        r = _r;
        env = _env;
    }

    function publish(bytes calldata share) external {
        r.publish(share);
    }

    receive() external payable {
        hits += 1;
        if (hits == 1) {
            (, uint32 v,,) = r.keyOf(address(this));
            r.seal(address(this), v, env);
        }
    }
}

contract Rfc10024Test is Test {
    Rfc10024 internal r;
    address internal alice = makeAddr("alice");
    address internal bob = makeAddr("bob");

    event KeyPublished(address indexed reader, uint32 indexed version, uint16 group, bytes share);
    event KeyRevoked(address indexed reader, uint32 indexed version);
    event Sealed(
        address indexed to, address indexed from, uint256 indexed id, uint32 keyVersion, uint256 value, bytes envelope
    );

    function setUp() public {
        r = new Rfc10024();
        vm.deal(bob, 10 ether);
    }

    function _bytes(uint256 n, uint8 fill) internal pure returns (bytes memory b) {
        b = new bytes(n);
        for (uint256 i = 0; i < n; i++) {
            b[i] = bytes1(uint8(fill + i));
        }
    }

    function _share(uint8 fill) internal pure returns (bytes memory) {
        return _bytes(1216, fill);
    }

    function _env(uint256 n) internal pure returns (bytes memory e) {
        e = _bytes(n, 7);
        e[0] = 0x01;
    }

    function test_constants() public view {
        assertEq(r.GROUP(), 0x11EC);
        assertEq(r.SHARE_LENGTH(), 1216);
        assertEq(r.MIN_ENVELOPE(), 1 + 1120 + 64 + 16);
        assertEq(r.MAX_ENVELOPE(), 1 + 1120 + 4096 + 16);
    }

    function test_publish_stores_hash_and_emits_bytes() public {
        bytes memory s = _share(1);
        vm.roll(1234);
        vm.warp(1_800_000_000);
        vm.expectEmit(true, true, false, true, address(r));
        emit KeyPublished(alice, 1, 0x11EC, s);
        vm.prank(alice);
        uint32 v = r.publish(s);
        assertEq(v, 1);
        (bytes32 h, uint32 ver, uint64 at, uint64 blk) = r.keyOf(alice);
        assertEq(h, keccak256(s));
        assertEq(ver, 1);
        assertEq(at, 1_800_000_000);
        assertEq(blk, 1234);
        (uint256 published, uint256 readers, uint256 envs) = r.stats();
        assertEq(published, 1);
        assertEq(readers, 1);
        assertEq(envs, 0);
    }

    function test_publish_rejects_wrong_lengths() public {
        vm.startPrank(alice);
        vm.expectRevert(abi.encodeWithSelector(Rfc10024.BadShareLength.selector, 1215));
        r.publish(_bytes(1215, 0));
        vm.expectRevert(abi.encodeWithSelector(Rfc10024.BadShareLength.selector, 1217));
        r.publish(_bytes(1217, 0));
        vm.expectRevert(abi.encodeWithSelector(Rfc10024.BadShareLength.selector, 0));
        r.publish("");
        // the SecP256r1MLKEM768 share size (1249) is a different group and is refused
        vm.expectRevert(abi.encodeWithSelector(Rfc10024.BadShareLength.selector, 1249));
        r.publish(_bytes(1249, 0));
        vm.stopPrank();
    }

    function test_versions_grow_and_readers_count_once() public {
        vm.startPrank(alice);
        assertEq(r.publish(_share(1)), 1);
        assertEq(r.publish(_share(2)), 2);
        assertEq(r.publish(_share(3)), 3);
        vm.stopPrank();
        (bytes32 h, uint32 v,,) = r.keyOf(alice);
        assertEq(h, keccak256(_share(3)));
        assertEq(v, 3);
        assertEq(r.readers(), 1);
        assertEq(r.keysPublished(), 3);
    }

    function test_revoke_then_publish_never_reuses_a_version() public {
        vm.startPrank(alice);
        r.publish(_share(1));
        vm.expectEmit(true, true, false, true, address(r));
        emit KeyRevoked(alice, 1);
        r.revoke();
        (bytes32 h, uint32 v, uint64 at, uint64 blk) = r.keyOf(alice);
        assertEq(h, bytes32(0));
        assertEq(v, 1);
        assertEq(at, 0);
        assertEq(blk, 0);
        assertEq(r.readers(), 0);
        vm.expectRevert(abi.encodeWithSelector(Rfc10024.NoKey.selector, alice));
        r.revoke();
        assertEq(r.publish(_share(2)), 2);
        vm.stopPrank();
        assertEq(r.readers(), 1);
    }

    function test_seal_emits_and_counts() public {
        vm.prank(alice);
        r.publish(_share(1));
        bytes memory e = _env(1201);
        vm.expectEmit(true, true, true, true, address(r));
        emit Sealed(alice, bob, 1, 1, 0, e);
        vm.prank(bob);
        assertEq(r.seal(alice, 1, e), 1);
        vm.prank(bob);
        assertEq(r.seal(alice, 1, _env(5233)), 2);
        assertEq(r.envelopes(), 2);
    }

    function test_seal_forwards_value() public {
        vm.prank(alice);
        r.publish(_share(1));
        uint256 before = alice.balance;
        vm.prank(bob);
        r.seal{value: 0.25 ether}(alice, 1, _env(1300));
        assertEq(alice.balance, before + 0.25 ether);
        assertEq(address(r).balance, 0);
    }

    function test_seal_reverts_when_value_is_refused() public {
        Refuser x = new Refuser();
        vm.prank(address(x));
        r.publish(_share(9));
        vm.prank(bob);
        vm.expectRevert(abi.encodeWithSelector(Rfc10024.ValueNotDelivered.selector, address(x)));
        r.seal{value: 1 ether}(address(x), 1, _env(1300));
        // without value the same envelope goes through
        vm.prank(bob);
        r.seal(address(x), 1, _env(1300));
        assertEq(r.envelopes(), 1);
    }

    function test_seal_needs_a_live_key_of_that_version() public {
        bytes memory e = _env(1300);
        vm.prank(bob);
        vm.expectRevert(abi.encodeWithSelector(Rfc10024.NoKey.selector, alice));
        r.seal(alice, 1, e);
        vm.startPrank(alice);
        r.publish(_share(1));
        r.publish(_share(2));
        vm.stopPrank();
        vm.prank(bob);
        vm.expectRevert(abi.encodeWithSelector(Rfc10024.StaleKey.selector, 2, 1));
        r.seal(alice, 1, e);
        vm.prank(alice);
        r.revoke();
        vm.prank(bob);
        vm.expectRevert(abi.encodeWithSelector(Rfc10024.NoKey.selector, alice));
        r.seal(alice, 2, e);
    }

    function test_seal_rejects_envelope_sizes() public {
        vm.prank(alice);
        r.publish(_share(1));
        vm.startPrank(bob);
        vm.expectRevert(abi.encodeWithSelector(Rfc10024.BadEnvelopeLength.selector, 1200));
        r.seal(alice, 1, _env(1200));
        vm.expectRevert(abi.encodeWithSelector(Rfc10024.BadEnvelopeLength.selector, 5234));
        r.seal(alice, 1, _env(5234));
        vm.stopPrank();
    }

    function test_reentrant_seal_from_the_recipient_is_harmless() public {
        bytes memory e = _env(1300);
        Reenter x = new Reenter(r, e);
        x.publish(_share(4));
        vm.prank(bob);
        r.seal{value: 1 ether}(address(x), 1, e);
        assertEq(x.hits(), 1);
        assertEq(r.envelopes(), 2);
        assertEq(address(x).balance, 1 ether);
        assertEq(address(r).balance, 0);
    }

    function test_contract_holds_nothing_and_has_no_receive() public {
        vm.prank(bob);
        (bool ok,) = address(r).call{value: 1}("");
        assertFalse(ok);
    }

    function testFuzz_share_length(uint16 n) public {
        uint256 len = bound(n, 0, 4000);
        vm.prank(alice);
        if (len != 1216) {
            vm.expectRevert(abi.encodeWithSelector(Rfc10024.BadShareLength.selector, len));
        }
        r.publish(new bytes(len));
    }

    function testFuzz_envelope_length(uint16 n, uint96 value) public {
        uint256 len = bound(n, 0, 6000);
        uint256 v = bound(value, 0, 5 ether);
        vm.prank(alice);
        r.publish(_share(1));
        uint256 before = alice.balance;
        vm.prank(bob);
        if (len < 1201 || len > 5233) {
            vm.expectRevert(abi.encodeWithSelector(Rfc10024.BadEnvelopeLength.selector, len));
            r.seal{value: v}(alice, 1, new bytes(len));
            assertEq(alice.balance, before);
        } else {
            r.seal{value: v}(alice, 1, new bytes(len));
            assertEq(alice.balance, before + v);
        }
    }

    function testFuzz_many_readers(uint8 count) public {
        uint256 c = bound(count, 1, 40);
        for (uint256 i = 0; i < c; i++) {
            vm.prank(address(uint160(0x1000 + i)));
            r.publish(_share(uint8(i)));
        }
        assertEq(r.readers(), c);
        vm.prank(address(uint160(0x1000)));
        r.revoke();
        assertEq(r.readers(), c - 1);
    }

    function test_gas_publish_and_seal() public {
        bytes memory s = _share(1);
        bytes memory e = _env(1265);
        vm.prank(alice);
        uint256 g0 = gasleft();
        r.publish(s);
        uint256 gPub = g0 - gasleft();
        vm.prank(bob);
        g0 = gasleft();
        r.seal(alice, 1, e);
        uint256 gSeal = g0 - gasleft();
        emit log_named_uint("publish gas (execution)", gPub);
        emit log_named_uint("seal gas (execution, 1 line note)", gSeal);
        assertLt(gPub, 120_000);
        assertLt(gSeal, 80_000);
    }
}
