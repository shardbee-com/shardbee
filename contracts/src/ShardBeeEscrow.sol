// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

/// @title ShardBeeEscrow
/// @notice Immutable, zero-admin ERC-20 pull-payment escrow settled by M-of-N EIP-712 cumulative vouchers.
contract ShardBeeEscrow {
    uint256 public constant MAX_VERIFIERS = 7;
    uint256 public constant MAX_CLAIM_WINDOW = 730 days;
    uint256 private constant SECP256K1_HALF_N =
        0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;
    bytes32 private constant EIP712_DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 private constant NAME_HASH = keccak256("ShardBeeEscrow");
    bytes32 private constant VERSION_HASH = keccak256("1");
    bytes32 public constant VOUCHER_TYPEHASH =
        keccak256("Voucher(bytes32 bountyId,address seeder,uint256 cumulativeAmount)");

    struct Bounty {
        address sponsor;
        uint64 claimDeadline;
        uint8 threshold;
        address token;
        uint256 deposited;
        uint256 remaining;
        address[] verifiers;
    }

    mapping(bytes32 => Bounty) private _b;
    mapping(bytes32 => mapping(address => uint256)) public claimed;
    uint256 private _lock = 1;

    event BountyCreated(bytes32 indexed id, address indexed sponsor, address indexed token, uint256 amount, uint64 claimDeadline, uint8 threshold, address[] verifiers);
    event Claimed(bytes32 indexed id, address indexed seeder, uint256 cumulativeAmount, uint256 delta);
    event Reclaimed(bytes32 indexed id, address indexed sponsor, uint256 refunded);

    error Reentrant();
    error BountyExists();
    error BountyNotFound();
    error InvalidAmount();
    error InvalidToken();
    error InvalidDeadline();
    error InvalidVerifiers();
    error InvalidThreshold();
    error InvalidSeeder();
    error ClaimWindowClosed();
    error ClaimWindowOpen();
    error Unauthorized();
    error NothingToClaim();
    error NothingToReclaim();
    error InsufficientRemaining();
    error InvalidSignature();
    error FeeOnTransferUnsupported();
    error TransferFailed();

    modifier nonReentrant() {
        if (_lock != 1) revert Reentrant();
        _lock = 2;
        _;
        _lock = 1;
    }

    function bountyIdOf(address sponsor, bytes32 salt) public pure returns (bytes32) {
        return keccak256(abi.encode(sponsor, salt));
    }

    function DOMAIN_SEPARATOR() public view returns (bytes32) {
        return keccak256(abi.encode(EIP712_DOMAIN_TYPEHASH, NAME_HASH, VERSION_HASH, block.chainid, address(this)));
    }

    function voucherDigest(bytes32 id, address seeder, uint256 cumulativeAmount) public view returns (bytes32) {
        return keccak256(abi.encodePacked("\x19\x01", DOMAIN_SEPARATOR(), keccak256(abi.encode(VOUCHER_TYPEHASH, id, seeder, cumulativeAmount))));
    }

    function getBounty(bytes32 id) external view returns (address sponsor, uint64 claimDeadline, uint8 threshold, address token, uint256 deposited, uint256 remaining, address[] memory verifiers) {
        Bounty storage b = _b[id];
        return (b.sponsor, b.claimDeadline, b.threshold, b.token, b.deposited, b.remaining, b.verifiers);
    }

    function createBounty(bytes32 salt, address token, uint256 amount, uint64 claimDeadline, address[] calldata verifiers, uint8 threshold) external nonReentrant returns (bytes32 id) {
        id = bountyIdOf(msg.sender, salt);
        if (_b[id].sponsor != address(0)) revert BountyExists();
        if (amount == 0) revert InvalidAmount();
        if (token.code.length == 0) revert InvalidToken();
        if (claimDeadline <= block.timestamp || claimDeadline > block.timestamp + MAX_CLAIM_WINDOW) revert InvalidDeadline();
        uint256 vlen = verifiers.length;
        if (vlen == 0 || vlen > MAX_VERIFIERS) revert InvalidVerifiers();
        if (threshold == 0 || threshold > vlen) revert InvalidThreshold();

        Bounty storage b = _b[id];
        b.sponsor = msg.sender;
        b.claimDeadline = claimDeadline;
        b.threshold = threshold;
        b.token = token;
        address prev = address(0);
        for (uint256 i = 0; i < vlen; ++i) {
            address v = verifiers[i];
            if (v <= prev) revert InvalidVerifiers();
            prev = v;
            b.verifiers.push(v);
        }

        uint256 beforeBal = _balanceOf(token, address(this));
        _safeTransferFrom(token, msg.sender, address(this), amount);
        uint256 afterBal = _balanceOf(token, address(this));
        if (afterBal < beforeBal || afterBal - beforeBal != amount) revert FeeOnTransferUnsupported();
        b.deposited = amount;
        b.remaining = amount;
        emit BountyCreated(id, msg.sender, token, amount, claimDeadline, threshold, verifiers);
    }

    function claim(bytes32 id, address seeder, uint256 cumulativeAmount, bytes[] calldata sigs) external nonReentrant returns (uint256 delta) {
        Bounty storage b = _b[id];
        if (b.sponsor == address(0)) revert BountyNotFound();
        if (block.timestamp > b.claimDeadline) revert ClaimWindowClosed();
        if (seeder == address(0) || seeder == address(this)) revert InvalidSeeder();

        address[] memory verifiers = b.verifiers;
        if (sigs.length < b.threshold || sigs.length > verifiers.length) revert InvalidSignature();
        uint256 prevClaimed = claimed[id][seeder];
        if (cumulativeAmount <= prevClaimed) revert NothingToClaim();
        delta = cumulativeAmount - prevClaimed;
        if (delta > b.remaining) revert InsufficientRemaining();

        _verifySigs(voucherDigest(id, seeder, cumulativeAmount), verifiers, sigs);
        claimed[id][seeder] = cumulativeAmount;
        b.remaining -= delta;
        _safeTransfer(b.token, seeder, delta);
        emit Claimed(id, seeder, cumulativeAmount, delta);
    }

    function reclaim(bytes32 id) external nonReentrant returns (uint256 refunded) {
        Bounty storage b = _b[id];
        if (b.sponsor == address(0)) revert BountyNotFound();
        if (msg.sender != b.sponsor) revert Unauthorized();
        if (block.timestamp <= b.claimDeadline) revert ClaimWindowOpen();
        refunded = b.remaining;
        if (refunded == 0) revert NothingToReclaim();
        b.remaining = 0;
        _safeTransfer(b.token, b.sponsor, refunded);
        emit Reclaimed(id, b.sponsor, refunded);
    }

    function _verifySigs(bytes32 digest, address[] memory verifiers, bytes[] calldata sigs) private pure {
        address prevSigner = address(0);
        uint256 vIdx = 0;
        uint256 vLen = verifiers.length;
        for (uint256 i = 0; i < sigs.length; ++i) {
            bytes calldata sig = sigs[i];
            if (sig.length != 65) revert InvalidSignature();
            bytes32 r;
            bytes32 s;
            uint8 v;
            assembly {
                r := calldataload(sig.offset)
                s := calldataload(add(sig.offset, 32))
                v := byte(0, calldataload(add(sig.offset, 64)))
            }
            if (r == bytes32(0) || uint256(s) == 0 || uint256(s) > SECP256K1_HALF_N || (v != 27 && v != 28)) revert InvalidSignature();
            address signer = ecrecover(digest, v, r, s);
            if (signer == address(0) || signer <= prevSigner) revert InvalidSignature();
            while (vIdx < vLen && verifiers[vIdx] < signer) ++vIdx;
            if (vIdx == vLen || verifiers[vIdx] != signer) revert InvalidSignature();
            prevSigner = signer;
            ++vIdx;
        }
    }

    function _balanceOf(address token, address account) private view returns (uint256) {
        (bool ok, bytes memory data) = token.staticcall(abi.encodeWithSelector(0x70a08231, account));
        if (!ok || data.length < 32) revert InvalidToken();
        return abi.decode(data, (uint256));
    }

    function _safeTransfer(address token, address to, uint256 amount) private {
        (bool ok, bytes memory data) = token.call(abi.encodeWithSelector(0xa9059cbb, to, amount));
        if (!ok || (data.length != 0 && (data.length < 32 || !abi.decode(data, (bool))))) revert TransferFailed();
    }

    function _safeTransferFrom(address token, address from, address to, uint256 amount) private {
        (bool ok, bytes memory data) = token.call(abi.encodeWithSelector(0x23b872dd, from, to, amount));
        if (!ok || (data.length != 0 && (data.length < 32 || !abi.decode(data, (bool))))) revert TransferFailed();
    }
}
