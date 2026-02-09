// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "forge-std/Test.sol";
import "../src/MetaTx.sol";

contract Target {
    uint256 public value;
    address public lastSender;
    function set(uint256 v) external { value = v; lastSender = _msgSender(); }
    function _msgSender() internal pure returns (address sender) {
        assembly { sender := shr(96, calldataload(sub(calldatasize(), 20))) }
    }
}

contract MetaTxTest is Test {
    MetaTx forwarder;
    Target target;
    uint256 signerKey = 0xA11CE;
    address signer;

    function setUp() public {
        forwarder = new MetaTx();
        target = new Target();
        signer = vm.addr(signerKey);
        vm.deal(address(forwarder), 10 ether);
    }

    function _buildReq(uint256 nonce) internal view returns (MetaTx.ForwardRequest memory) {
        return MetaTx.ForwardRequest({
            from: signer,
            to: address(target),
            value: 0,
            gas: 100_000,
            nonce: nonce,
            data: abi.encodeCall(Target.set, (42))
        });
    }

    function _sign(MetaTx.ForwardRequest memory req) internal view returns (bytes memory) {
        bytes32 digest = keccak256(abi.encodePacked(
            "\x19\x01",
            forwarder.DOMAIN_SEPARATOR(),
            keccak256(abi.encode(
                forwarder.TYPEHASH(),
                req.from, req.to, req.value, req.gas, req.nonce,
                keccak256(req.data)
            ))
        ));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(signerKey, digest);
        return abi.encodePacked(r, s, v);
    }

    // ─── Execute ─────────────────────────────────────────────────────
    function test_execute() public {
        MetaTx.ForwardRequest memory req = _buildReq(0);
        bytes memory sig = _sign(req);
        forwarder.execute(req, sig);
        assertEq(target.value(), 42);
        assertEq(target.lastSender(), signer);
        assertEq(forwarder.nonces(signer), 1);
        assertEq(forwarder.totalForwarded(), 1);
    }

    function test_execute_invalidSig() public {
        MetaTx.ForwardRequest memory req = _buildReq(0);
        bytes memory sig = _sign(req);
        sig[0] = bytes1(uint8(sig[0]) ^ 0xFF); // corrupt
        vm.expectRevert("invalid signature");
        forwarder.execute(req, sig);
    }

    function test_execute_badNonce() public {
        MetaTx.ForwardRequest memory req = _buildReq(1); // should be 0
        bytes memory sig = _sign(req);
        vm.expectRevert("invalid nonce");
        forwarder.execute(req, sig);
    }

    function test_execute_replayProtection() public {
        MetaTx.ForwardRequest memory req = _buildReq(0);
        bytes memory sig = _sign(req);
        forwarder.execute(req, sig);
        vm.expectRevert("invalid nonce");
        forwarder.execute(req, sig);
    }

    function test_execute_sigLength() public {
        MetaTx.ForwardRequest memory req = _buildReq(0);
        vm.expectRevert("invalid sig length");
        forwarder.execute(req, hex"0011");
    }

    // ─── Batch ───────────────────────────────────────────────────────
    function test_batch() public {
        MetaTx.ForwardRequest[] memory reqs = new MetaTx.ForwardRequest[](2);
        bytes[] memory sigs = new bytes[](2);
        reqs[0] = _buildReq(0); sigs[0] = _sign(reqs[0]);
        reqs[1] = _buildReq(1); sigs[1] = _sign(reqs[1]);
        forwarder.executeBatch(reqs, sigs);
        assertEq(forwarder.totalForwarded(), 2);
    }

    function test_batch_lengthMismatch() public {
        MetaTx.ForwardRequest[] memory reqs = new MetaTx.ForwardRequest[](1);
        bytes[] memory sigs = new bytes[](2);
        vm.expectRevert("length mismatch");
        forwarder.executeBatch(reqs, sigs);
    }

    function test_batch_empty() public {
        MetaTx.ForwardRequest[] memory reqs = new MetaTx.ForwardRequest[](0);
        bytes[] memory sigs = new bytes[](0);
        vm.expectRevert("empty batch");
        forwarder.executeBatch(reqs, sigs);
    }

    // ─── Admin ───────────────────────────────────────────────────────
    function test_withdraw() public {
        uint256 bal = address(this).balance;
        forwarder.withdraw();
        assertEq(address(this).balance, bal + 10 ether);
    }

    function test_withdraw_notOwner() public {
        vm.prank(signer);
        vm.expectRevert("not owner");
        forwarder.withdraw();
    }

    // ─── Views ───────────────────────────────────────────────────────
    function test_nonce_initial() public view { assertEq(forwarder.nonces(signer), 0); }
    function test_domainSeparator() public view { assertTrue(forwarder.DOMAIN_SEPARATOR() != bytes32(0)); }

    receive() external payable {}
}
