// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @title MetaTx — EIP-712 meta-transaction forwarder for gasless txs
contract MetaTx {
    struct ForwardRequest {
        address from;
        address to;
        uint256 value;
        uint256 gas;
        uint256 nonce;
        bytes data;
    }

    bytes32 public constant TYPEHASH = keccak256(
        "ForwardRequest(address from,address to,uint256 value,uint256 gas,uint256 nonce,bytes data)"
    );
    bytes32 public immutable DOMAIN_SEPARATOR;
    mapping(address => uint256) public nonces;
    address public owner;
    uint256 public totalForwarded;

    event Forwarded(address indexed from, address indexed to, bool success, uint256 nonce);

    modifier onlyOwner() { require(msg.sender == owner, "not owner"); _; }

    constructor() {
        owner = msg.sender;
        DOMAIN_SEPARATOR = keccak256(abi.encode(
            keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
            keccak256("MetaTx"),
            keccak256("1"),
            block.chainid,
            address(this)
        ));
    }

    receive() external payable {}

    function execute(ForwardRequest calldata req, bytes calldata signature) external payable returns (bool, bytes memory) {
        require(_verify(req, signature), "invalid signature");
        require(nonces[req.from] == req.nonce, "invalid nonce");
        nonces[req.from]++;
        totalForwarded++;

        (bool success, bytes memory result) = req.to.call{gas: req.gas, value: req.value}(
            abi.encodePacked(req.data, req.from)
        );
        emit Forwarded(req.from, req.to, success, req.nonce);
        return (success, result);
    }

    function executeBatch(ForwardRequest[] calldata reqs, bytes[] calldata sigs) external payable {
        require(reqs.length == sigs.length, "length mismatch");
        require(reqs.length > 0, "empty batch");
        for (uint256 i; i < reqs.length; i++) {
            require(_verify(reqs[i], sigs[i]), "invalid sig");
            require(nonces[reqs[i].from] == reqs[i].nonce, "bad nonce");
            nonces[reqs[i].from]++;
            totalForwarded++;
            (bool ok,) = reqs[i].to.call{gas: reqs[i].gas, value: reqs[i].value}(
                abi.encodePacked(reqs[i].data, reqs[i].from)
            );
            emit Forwarded(reqs[i].from, reqs[i].to, ok, reqs[i].nonce);
        }
    }

    function _verify(ForwardRequest calldata req, bytes calldata sig) internal view returns (bool) {
        bytes32 digest = keccak256(abi.encodePacked(
            "\x19\x01",
            DOMAIN_SEPARATOR,
            keccak256(abi.encode(TYPEHASH, req.from, req.to, req.value, req.gas, req.nonce, keccak256(req.data)))
        ));
        (uint8 v, bytes32 r, bytes32 s) = _splitSig(sig);
        address signer = ecrecover(digest, v, r, s);
        return signer == req.from && signer != address(0);
    }

    function _splitSig(bytes calldata sig) internal pure returns (uint8 v, bytes32 r, bytes32 s) {
        require(sig.length == 65, "invalid sig length");
        r = bytes32(sig[0:32]);
        s = bytes32(sig[32:64]);
        v = uint8(sig[64]);
    }

    function withdraw() external onlyOwner {
        (bool ok,) = owner.call{value: address(this).balance}("");
        require(ok, "withdraw failed");
    }
}
