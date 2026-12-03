// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// @title RFC 10024 on Elysium: reader keys and sealed envelopes
/// @notice A public directory of RFC 10024 X25519MLKEM768 client shares and a post box for envelopes sealed to them.
///
/// A share is 1216 bytes: the ML-KEM-768 encapsulation key (1184 bytes) followed by an X25519 public share (32 bytes),
/// the client share layout of RFC 10024 Section 4.1. An envelope is 0x01, the 1120-byte server share of RFC 10024
/// Section 4.2, then an AES-256-GCM body keyed by the hybrid shared secret through the Elysium profile's transcript
/// bound HKDF. Shares and envelopes are made and opened in the reader's browser; this contract only checks sizes and
/// key versions, keeps a hash of each live share, and emits the bytes as events.
///
/// There is no owner, no fee, no pause and no upgrade path. HYPE sent with an envelope goes straight to its recipient.
/// Every transaction on Elysium is still authorised by a classical secp256k1 signature: this contract protects what
/// an envelope says, not who may send one.
contract Rfc10024 {
    /// @notice X25519MLKEM768 in the IANA TLS Supported Groups registry (RFC 10024 Section 7.1).
    uint16 public constant GROUP = 0x11EC;
    uint256 public constant SHARE_LENGTH = 1216;
    /// @notice 1 version byte + 1120 server share + 64 smallest padded body + 16 tag.
    uint256 public constant MIN_ENVELOPE = 1201;
    /// @notice 1 version byte + 1120 server share + 4096 largest body + 16 tag.
    uint256 public constant MAX_ENVELOPE = 5233;

    struct Key {
        bytes32 shareHash; // keccak256 of the live share; zero when the reader has none
        uint32 version; // last version published by this reader; never reused, survives a revoke
        uint64 publishedAt; // unix seconds of the live share
        uint64 publishedBlock; // block of the KeyPublished event that carries the live share
    }

    mapping(address => Key) internal _keys;

    /// @notice How many shares were ever published.
    uint256 public keysPublished;
    /// @notice How many addresses hold a live share now.
    uint256 public readers;
    /// @notice How many envelopes were ever sealed; also the id of the last one.
    uint256 public envelopes;

    event KeyPublished(address indexed reader, uint32 indexed version, uint16 group, bytes share);
    event KeyRevoked(address indexed reader, uint32 indexed version);
    event Sealed(
        address indexed to, address indexed from, uint256 indexed id, uint32 keyVersion, uint256 value, bytes envelope
    );

    error BadShareLength(uint256 length);
    error BadEnvelopeLength(uint256 length);
    error NoKey(address reader);
    error StaleKey(uint32 live, uint32 given);
    error ValueNotDelivered(address to);

    /// @notice Publish a new reader share for msg.sender. Earlier versions stay readable by their owner but no new
    ///         envelope can be sealed to them.
    function publish(bytes calldata share) external returns (uint32 version) {
        if (share.length != SHARE_LENGTH) revert BadShareLength(share.length);
        Key storage k = _keys[msg.sender];
        if (k.shareHash == bytes32(0)) readers += 1;
        version = k.version + 1;
        k.shareHash = keccak256(share);
        k.version = version;
        k.publishedAt = uint64(block.timestamp);
        k.publishedBlock = uint64(block.number);
        keysPublished += 1;
        emit KeyPublished(msg.sender, version, GROUP, share);
    }

    /// @notice Withdraw the live share. Nothing more can be sealed to msg.sender until a new share is published.
    function revoke() external {
        Key storage k = _keys[msg.sender];
        if (k.shareHash == bytes32(0)) revert NoKey(msg.sender);
        k.shareHash = bytes32(0);
        k.publishedAt = 0;
        k.publishedBlock = 0;
        readers -= 1;
        emit KeyRevoked(msg.sender, k.version);
    }

    /// @notice Post an envelope sealed to `to`'s live share `keyVersion`, with any HYPE sent along going to `to`.
    function seal(address to, uint32 keyVersion, bytes calldata envelope) external payable returns (uint256 id) {
        Key storage k = _keys[to];
        if (k.shareHash == bytes32(0)) revert NoKey(to);
        if (k.version != keyVersion) revert StaleKey(k.version, keyVersion);
        if (envelope.length < MIN_ENVELOPE || envelope.length > MAX_ENVELOPE) revert BadEnvelopeLength(envelope.length);
        id = ++envelopes;
        emit Sealed(to, msg.sender, id, keyVersion, msg.value, envelope);
        if (msg.value != 0) {
            (bool ok,) = to.call{value: msg.value}("");
            if (!ok) revert ValueNotDelivered(to);
        }
    }

    /// @notice The live share of `reader`: its hash, version, time and the block whose KeyPublished event holds the bytes.
    function keyOf(address reader)
        external
        view
        returns (bytes32 shareHash, uint32 version, uint64 publishedAt, uint64 publishedBlock)
    {
        Key storage k = _keys[reader];
        return (k.shareHash, k.version, k.publishedAt, k.publishedBlock);
    }

    /// @notice Counters in one call: shares ever published, readers with a live share, envelopes sealed.
    function stats() external view returns (uint256, uint256, uint256) {
        return (keysPublished, readers, envelopes);
    }
}
