// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

/// @title HARBOR Mandate Registry
/// @notice Stores immutable mandate commitments and enforces signed owner revocation.
contract MandateRegistry {
    struct Mandate {
        address owner;
        bytes32 mandateHash;
        uint64 expiresAtMs;
        uint64 createdAt;
        bool revoked;
    }

    bytes32 private constant DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");

    bytes32 private constant LIFECYCLE_TYPEHASH =
        keccak256("MandateLifecycleAuthorization(string operation,string mandateId,bytes32 mandateHash,uint256 mandateExpiresAtMs,uint256 expiresAt,uint256 nonce)");

    bytes32 private constant NAME_HASH =
        keccak256("HARBOR Agent Authorization");

    bytes32 private constant VERSION_HASH =
        keccak256("1");

    uint256 private constant SECP256K1_HALF_ORDER =
        0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0;

    mapping(bytes32 => Mandate) private mandates;
    mapping(address => mapping(uint256 => bool)) public usedNonces;

    error InvalidMandateId();
    error InvalidMandateHash();
    error InvalidExpiry();
    error MandateAlreadyExists();
    error MandateNotFound();
    error MandateAlreadyRevoked();
    error InvalidSignature();
    error InvalidNonce();
    error AuthorizationExpired();

    event MandateRegistered(
        bytes32 indexed mandateKey,
        address indexed owner,
        bytes32 mandateHash,
        uint64 expiresAtMs
    );

    event MandateRevoked(
        bytes32 indexed mandateKey,
        address indexed owner,
        uint64 revokedAt
    );

    function registerMandate(
        string calldata mandateId,
        bytes32 mandateHash,
        uint64 mandateExpiresAtMs,
        uint256 authorizationExpiresAtMs,
        uint256 nonce,
        bytes calldata signature
    ) external {
        _validateMandateId(mandateId);

        if (mandateHash == bytes32(0)) revert InvalidMandateHash();

        if (uint256(mandateExpiresAtMs) <= block.timestamp * 1000) {
            revert InvalidExpiry();
        }

        bytes32 mandateKey = keccak256(bytes(mandateId));

        if (mandates[mandateKey].owner != address(0)) {
            revert MandateAlreadyExists();
        }

        address owner = _verifyLifecycleAuthorization(
            "CREATE",
            mandateId,
            mandateHash,
            uint256(mandateExpiresAtMs),
            authorizationExpiresAtMs,
            nonce,
            signature
        );

        // The transaction sender must be the recovered signing owner.
        if (owner != msg.sender) revert InvalidSignature();

        usedNonces[owner][nonce] = true;

        mandates[mandateKey] = Mandate({
            owner: owner,
            mandateHash: mandateHash,
            expiresAtMs: mandateExpiresAtMs,
            createdAt: uint64(block.timestamp),
            revoked: false
        });

        emit MandateRegistered(
            mandateKey,
            owner,
            mandateHash,
            mandateExpiresAtMs
        );
    }

    function revokeMandate(
        string calldata mandateId,
        uint256 authorizationExpiresAtMs,
        uint256 nonce,
        bytes calldata signature
    ) external {
        _validateMandateId(mandateId);

        bytes32 mandateKey = keccak256(bytes(mandateId));
        Mandate storage mandate = mandates[mandateKey];

        if (mandate.owner == address(0)) revert MandateNotFound();
        if (mandate.revoked) revert MandateAlreadyRevoked();

        address owner = _verifyLifecycleAuthorization(
            "REVOKE",
            mandateId,
            mandate.mandateHash,
            uint256(mandate.expiresAtMs),
            authorizationExpiresAtMs,
            nonce,
            signature
        );

        // Both the recovered signer and transaction sender must be the owner.
        if (owner != mandate.owner || owner != msg.sender) {
            revert InvalidSignature();
        }

        usedNonces[owner][nonce] = true;
        mandate.revoked = true;

        emit MandateRevoked(
            mandateKey,
            owner,
            uint64(block.timestamp)
        );
    }

    function getMandate(
        string calldata mandateId
    )
        external
        view
        returns (
            address owner,
            bytes32 mandateHash,
            uint64 expiresAtMs,
            uint64 createdAt,
            bool revoked
        )
    {
        _validateMandateId(mandateId);

        Mandate storage mandate = mandates[keccak256(bytes(mandateId))];

        if (mandate.owner == address(0)) revert MandateNotFound();

        return (
            mandate.owner,
            mandate.mandateHash,
            mandate.expiresAtMs,
            mandate.createdAt,
            mandate.revoked
        );
    }

    function isRevoked(string calldata mandateId) external view returns (bool) {
        _validateMandateId(mandateId);

        Mandate storage mandate = mandates[keccak256(bytes(mandateId))];

        if (mandate.owner == address(0)) revert MandateNotFound();

        return mandate.revoked;
    }

    function isActive(string calldata mandateId) external view returns (bool) {
        _validateMandateId(mandateId);

        Mandate storage mandate = mandates[keccak256(bytes(mandateId))];

        return
            mandate.owner != address(0) &&
            !mandate.revoked &&
            block.timestamp * 1000 < uint256(mandate.expiresAtMs);
    }

    function _validateMandateId(string calldata mandateId) private pure {
        if (bytes(mandateId).length == 0 || bytes(mandateId).length > 512) {
            revert InvalidMandateId();
        }
    }

    function _domainSeparator() private view returns (bytes32) {
        return keccak256(
            abi.encode(
                DOMAIN_TYPEHASH,
                NAME_HASH,
                VERSION_HASH,
                block.chainid,
                address(this)
            )
        );
    }

    function _verifyLifecycleAuthorization(
        string memory operation,
        string calldata mandateId,
        bytes32 mandateHash,
        uint256 mandateExpiresAtMs,
        uint256 authorizationExpiresAtMs,
        uint256 nonce,
        bytes calldata signature
    ) private view returns (address signer) {
        if (authorizationExpiresAtMs <= block.timestamp * 1000) {
            revert AuthorizationExpired();
        }

        bytes32 structHash = keccak256(
            abi.encode(
                LIFECYCLE_TYPEHASH,
                keccak256(bytes(operation)),
                keccak256(bytes(mandateId)),
                mandateHash,
                mandateExpiresAtMs,
                authorizationExpiresAtMs,
                nonce
            )
        );

        bytes32 digest = keccak256(
            abi.encodePacked("\x19\x01", _domainSeparator(), structHash)
        );

        signer = _recoverSigner(digest, signature);

        if (usedNonces[signer][nonce]) revert InvalidNonce();
    }

    function _recoverSigner(
        bytes32 digest,
        bytes calldata signature
    ) private pure returns (address signer) {
        if (signature.length != 65) revert InvalidSignature();

        bytes32 r;
        bytes32 s;
        uint8 v;

        assembly {
            r := calldataload(signature.offset)
            s := calldataload(add(signature.offset, 32))
            v := byte(0, calldataload(add(signature.offset, 64)))
        }

        if (
            uint256(s) == 0 ||
            uint256(s) > SECP256K1_HALF_ORDER ||
            (v != 27 && v != 28)
        ) {
            revert InvalidSignature();
        }

        signer = ecrecover(digest, v, r, s);

        if (signer == address(0)) revert InvalidSignature();
    }
}
