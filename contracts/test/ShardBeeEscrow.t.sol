// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {ShardBeeEscrow} from "../src/ShardBeeEscrow.sol";
import {Deploy} from "../script/Deploy.s.sol";
import {TestBase} from "./TestBase.sol";
import {
    MockERC20,
    MockVoidERC20,
    MockFalseReturnERC20,
    MockFeeOnTransferERC20,
    MockShortReturnERC20,
    MockReentrantERC20
} from "./mocks/MockTokens.sol";

/// @notice Unit, fuzz, and CREATE2 deployment tests for ShardBeeEscrow.
contract ShardBeeEscrowTest is TestBase {
    uint256 private constant SECP256K1_N =
        0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;

    ShardBeeEscrow internal escrow;
    MockERC20 internal usdc;
    MockVoidERC20 internal usdt;

    address internal sponsor = address(0xA11CE);
    address internal seeder1 = address(0x5EED1);
    address internal seeder2 = address(0x5EED2);
    address internal relayer = address(0xB0B);

    uint256[] internal verifierPks;
    address[] internal verifierAddrs;

    function setUp() public {
        vm.warp(1_700_000_000);
        vm.chainId(8453);
        escrow = new ShardBeeEscrow();
        usdc = new MockERC20();
        usdt = new MockVoidERC20();

        // Create 7 deterministic verifier keys sorted ascending by EVM address.
        uint256[7] memory rawPks = [uint256(101), 102, 103, 104, 105, 106, 107];
        address[7] memory rawAddrs;
        for (uint256 i; i < 7; ++i) {
            rawAddrs[i] = vm.addr(rawPks[i]);
        }
        for (uint256 i; i < 7; ++i) {
            for (uint256 j = i + 1; j < 7; ++j) {
                if (rawAddrs[j] < rawAddrs[i]) {
                    (rawAddrs[i], rawAddrs[j]) = (rawAddrs[j], rawAddrs[i]);
                    (rawPks[i], rawPks[j]) = (rawPks[j], rawPks[i]);
                }
            }
        }
        for (uint256 i; i < 7; ++i) {
            verifierPks.push(rawPks[i]);
            verifierAddrs.push(rawAddrs[i]);
        }

        usdc.mint(sponsor, 1_000_000_000_000);
        usdt.mint(sponsor, 1_000_000_000_000);
    }

    function _sliceVerifiers(uint256 n) internal view returns (address[] memory out) {
        out = new address[](n);
        for (uint256 i; i < n; ++i) {
            out[i] = verifierAddrs[i];
        }
    }

    function _signDigest(uint256 pk, bytes32 digest) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);
        return abi.encodePacked(r, s, v);
    }

    function _signVoucher(bytes32 id, address seeder, uint256 cumulative, uint256[] memory indices)
        internal
        view
        returns (bytes[] memory sigs)
    {
        bytes32 digest = escrow.voucherDigest(id, seeder, cumulative);
        sigs = new bytes[](indices.length);
        for (uint256 i; i < indices.length; ++i) {
            sigs[i] = _signDigest(verifierPks[indices[i]], digest);
        }
    }

    function _createDefaultBounty(bytes32 salt, uint256 amount, uint256 numVerifiers, uint8 threshold)
        internal
        returns (bytes32 id)
    {
        address[] memory vs = _sliceVerifiers(numVerifiers);
        uint64 deadline = uint64(block.timestamp + 30 days);
        vm.startPrank(sponsor);
        usdc.approve(address(escrow), amount);
        id = escrow.createBounty(salt, address(usdc), amount, deadline, vs, threshold);
        vm.stopPrank();
    }

    // -------------------------------------------------------------------------
    // createBounty tests
    // -------------------------------------------------------------------------

    function test_createBounty_happyPath_and_getBounty() public {
        bytes32 salt = keccak256("bounty-1");
        uint256 amount = 500_000_000;
        address[] memory vs = _sliceVerifiers(3);
        uint64 deadline = uint64(block.timestamp + 14 days);

        bytes32 expectedId = escrow.bountyIdOf(sponsor, salt);
        assertEq(expectedId, keccak256(abi.encode(sponsor, salt)));

        vm.startPrank(sponsor);
        usdc.approve(address(escrow), amount);
        vm.expectEmit(true, true, true, true);
        emit ShardBeeEscrow.BountyCreated(expectedId, sponsor, address(usdc), amount, deadline, 2, vs);
        bytes32 id = escrow.createBounty(salt, address(usdc), amount, deadline, vs, 2);
        vm.stopPrank();

        assertEq(id, expectedId);
        assertEq(usdc.balanceOf(address(escrow)), amount);

        (
            address sp,
            uint64 dl,
            uint8 thr,
            address tok,
            uint256 dep,
            uint256 rem,
            address[] memory storedVs
        ) = escrow.getBounty(id);
        assertEq(sp, sponsor);
        assertEq(uint256(dl), uint256(deadline));
        assertEq(uint256(thr), 2);
        assertEq(tok, address(usdc));
        assertEq(dep, amount);
        assertEq(rem, amount);
        assertEq(storedVs.length, 3);
        for (uint256 i; i < 3; ++i) {
            assertEq(storedVs[i], vs[i]);
        }
    }

    function test_createBounty_reverts_invalidParams() public {
        address[] memory vs1 = _sliceVerifiers(1);
        uint64 okDeadline = uint64(block.timestamp + 10 days);

        // Zero amount
        vm.prank(sponsor);
        vm.expectRevert(ShardBeeEscrow.InvalidAmount.selector);
        escrow.createBounty(bytes32(uint256(1)), address(usdc), 0, okDeadline, vs1, 1);

        // EOA token (no code)
        vm.prank(sponsor);
        vm.expectRevert(ShardBeeEscrow.InvalidToken.selector);
        escrow.createBounty(bytes32(uint256(2)), address(0x1234), 100, okDeadline, vs1, 1);

        // Deadline == block.timestamp
        vm.prank(sponsor);
        vm.expectRevert(ShardBeeEscrow.InvalidDeadline.selector);
        escrow.createBounty(bytes32(uint256(3)), address(usdc), 100, uint64(block.timestamp), vs1, 1);

        // Deadline > block.timestamp + 730 days
        vm.prank(sponsor);
        vm.expectRevert(ShardBeeEscrow.InvalidDeadline.selector);
        escrow.createBounty(bytes32(uint256(4)), address(usdc), 100, uint64(block.timestamp + 730 days + 1), vs1, 1);

        // Empty verifiers
        address[] memory emptyVs = new address[](0);
        vm.prank(sponsor);
        vm.expectRevert(ShardBeeEscrow.InvalidVerifiers.selector);
        escrow.createBounty(bytes32(uint256(5)), address(usdc), 100, okDeadline, emptyVs, 1);

        // > 7 verifiers
        address[] memory eightVs = new address[](8);
        for (uint256 i; i < 8; ++i) {
            eightVs[i] = address(uint160(i + 1));
        }
        vm.prank(sponsor);
        vm.expectRevert(ShardBeeEscrow.InvalidVerifiers.selector);
        escrow.createBounty(bytes32(uint256(6)), address(usdc), 100, okDeadline, eightVs, 1);

        // Threshold 0 or > verifiers.length
        vm.prank(sponsor);
        vm.expectRevert(ShardBeeEscrow.InvalidThreshold.selector);
        escrow.createBounty(bytes32(uint256(7)), address(usdc), 100, okDeadline, vs1, 0);

        vm.prank(sponsor);
        vm.expectRevert(ShardBeeEscrow.InvalidThreshold.selector);
        escrow.createBounty(bytes32(uint256(8)), address(usdc), 100, okDeadline, vs1, 2);

        // Zero address verifier
        address[] memory zeroV = new address[](1);
        zeroV[0] = address(0);
        vm.prank(sponsor);
        vm.expectRevert(ShardBeeEscrow.InvalidVerifiers.selector);
        escrow.createBounty(bytes32(uint256(9)), address(usdc), 100, okDeadline, zeroV, 1);

        // Duplicate verifier
        address[] memory dupVs = new address[](2);
        dupVs[0] = verifierAddrs[0];
        dupVs[1] = verifierAddrs[0];
        vm.prank(sponsor);
        vm.expectRevert(ShardBeeEscrow.InvalidVerifiers.selector);
        escrow.createBounty(bytes32(uint256(10)), address(usdc), 100, okDeadline, dupVs, 1);

        // Unsorted verifiers
        address[] memory unsortedVs = new address[](2);
        unsortedVs[0] = verifierAddrs[1];
        unsortedVs[1] = verifierAddrs[0];
        vm.prank(sponsor);
        vm.expectRevert(ShardBeeEscrow.InvalidVerifiers.selector);
        escrow.createBounty(bytes32(uint256(11)), address(usdc), 100, okDeadline, unsortedVs, 1);
    }

    function test_createBounty_reusedIdPermanentlyRejectedEvenAfterReclaim() public {
        bytes32 salt = keccak256("no-reuse");
        bytes32 id = _createDefaultBounty(salt, 1000, 1, 1);

        // Duplicate immediately reverts
        vm.startPrank(sponsor);
        usdc.approve(address(escrow), 1000);
        vm.expectRevert(ShardBeeEscrow.BountyExists.selector);
        escrow.createBounty(salt, address(usdc), 1000, uint64(block.timestamp + 30 days), _sliceVerifiers(1), 1);

        // Reclaim after deadline
        vm.warp(block.timestamp + 30 days + 1);
        escrow.reclaim(id);

        // Still permanently rejected!
        vm.expectRevert(ShardBeeEscrow.BountyExists.selector);
        escrow.createBounty(salt, address(usdc), 1000, uint64(block.timestamp + 30 days), _sliceVerifiers(1), 1);
        vm.stopPrank();
    }

    function test_createBounty_exactMaxDeadlineAccepted() public {
        address[] memory vs = _sliceVerifiers(1);
        uint64 maxDl = uint64(block.timestamp + 730 days);
        vm.startPrank(sponsor);
        usdc.approve(address(escrow), 1000);
        bytes32 id = escrow.createBounty(keccak256("max-dl"), address(usdc), 1000, maxDl, vs, 1);
        vm.stopPrank();
        (, uint64 dl,,,,,) = escrow.getBounty(id);
        assertEq(uint256(dl), uint256(maxDl));
    }

    function test_voidReturnUSDT_fullLifecycle() public {
        address[] memory vs = _sliceVerifiers(2);
        uint64 dl = uint64(block.timestamp + 10 days);
        vm.startPrank(sponsor);
        usdt.approve(address(escrow), 5000);
        bytes32 id = escrow.createBounty(keccak256("usdt"), address(usdt), 5000, dl, vs, 2);
        vm.stopPrank();

        uint256[] memory idx = new uint256[](2);
        idx[0] = 0;
        idx[1] = 1;
        bytes[] memory sigs = _signVoucher(id, seeder1, 3000, idx);

        vm.prank(relayer);
        uint256 delta = escrow.claim(id, seeder1, 3000, sigs);
        assertEq(delta, 3000);
        assertEq(usdt.balanceOf(seeder1), 3000);

        vm.warp(dl + 1);
        vm.prank(sponsor);
        uint256 refunded = escrow.reclaim(id);
        assertEq(refunded, 2000);
        assertEq(usdt.balanceOf(address(escrow)), 0);
    }

    function test_rejectsFeeOnTransfer_falseReturn_shortReturnTokens() public {
        address[] memory vs = _sliceVerifiers(1);
        uint64 dl = uint64(block.timestamp + 10 days);

        MockFeeOnTransferERC20 fot = new MockFeeOnTransferERC20();
        fot.mint(sponsor, 10_000);
        vm.startPrank(sponsor);
        fot.approve(address(escrow), 10_000);
        vm.expectRevert(ShardBeeEscrow.FeeOnTransferUnsupported.selector);
        escrow.createBounty(keccak256("fot"), address(fot), 1000, dl, vs, 1);
        vm.stopPrank();

        MockFalseReturnERC20 falseTok = new MockFalseReturnERC20();
        falseTok.mint(sponsor, 10_000);
        vm.prank(sponsor);
        vm.expectRevert(ShardBeeEscrow.TransferFailed.selector);
        escrow.createBounty(keccak256("false"), address(falseTok), 1000, dl, vs, 1);

        MockShortReturnERC20 shortTok = new MockShortReturnERC20();
        shortTok.mint(sponsor, 10_000);
        vm.prank(sponsor);
        vm.expectRevert(ShardBeeEscrow.TransferFailed.selector);
        escrow.createBounty(keccak256("short"), address(shortTok), 1000, dl, vs, 1);
    }

    // -------------------------------------------------------------------------
    // claim tests
    // -------------------------------------------------------------------------

    function test_claim_2of3_cumulativeMilestones_and_permissionlessCaller() public {
        bytes32 id = _createDefaultBounty(keccak256("2of3"), 1000, 3, 2);

        // Milestone 1: verifiers [0, 2] sign 300
        uint256[] memory idx1 = new uint256[](2);
        idx1[0] = 0;
        idx1[1] = 2;
        bytes[] memory sigs1 = _signVoucher(id, seeder1, 300, idx1);

        vm.prank(relayer);
        vm.expectEmit(true, true, false, true);
        emit ShardBeeEscrow.Claimed(id, seeder1, 300, 300);
        uint256 d1 = escrow.claim(id, seeder1, 300, sigs1);
        assertEq(d1, 300);
        assertEq(usdc.balanceOf(seeder1), 300);
        assertEq(usdc.balanceOf(relayer), 0);
        assertEq(escrow.claimed(id, seeder1), 300);

        // Milestone 2: verifiers [1, 2] sign 750 -> pays delta 450
        uint256[] memory idx2 = new uint256[](2);
        idx2[0] = 1;
        idx2[1] = 2;
        bytes[] memory sigs2 = _signVoucher(id, seeder1, 750, idx2);

        vm.prank(seeder1);
        uint256 d2 = escrow.claim(id, seeder1, 750, sigs2);
        assertEq(d2, 450);
        assertEq(usdc.balanceOf(seeder1), 750);
        assertEq(escrow.claimed(id, seeder1), 750);

        // Replay of 750 or lower 300 reverts
        vm.expectRevert(ShardBeeEscrow.NothingToClaim.selector);
        escrow.claim(id, seeder1, 750, sigs2);
        vm.expectRevert(ShardBeeEscrow.NothingToClaim.selector);
        escrow.claim(id, seeder1, 300, sigs1);
    }

    function test_claim_7of7_maxVerifiers() public {
        bytes32 id = _createDefaultBounty(keccak256("7of7"), 700, 7, 7);
        uint256[] memory idx = new uint256[](7);
        for (uint256 i; i < 7; ++i) {
            idx[i] = i;
        }
        bytes[] memory sigs = _signVoucher(id, seeder1, 700, idx);
        uint256 d = escrow.claim(id, seeder1, 700, sigs);
        assertEq(d, 700);
        assertEq(usdc.balanceOf(seeder1), 700);
    }

    function test_claim_strictAccounting_overAllocationReverts_lowerMilestoneSucceeds() public {
        bytes32 id = _createDefaultBounty(keccak256("strict"), 500, 2, 2);
        uint256[] memory idx = new uint256[](2);
        idx[0] = 0;
        idx[1] = 1;

        // seeder1 claims 300 (remaining = 200)
        escrow.claim(id, seeder1, 300, _signVoucher(id, seeder1, 300, idx));

        // seeder2 has over-allocated voucher for 250 (> remaining 200): MUST revert strictly
        bytes[] memory overSigs = _signVoucher(id, seeder2, 250, idx);
        vm.expectRevert(ShardBeeEscrow.InsufficientRemaining.selector);
        escrow.claim(id, seeder2, 250, overSigs);

        // seeder2 can still claim lower qualifying milestone of 200
        bytes[] memory fitSigs = _signVoucher(id, seeder2, 200, idx);
        uint256 d = escrow.claim(id, seeder2, 200, fitSigs);
        assertEq(d, 200);
        assertEq(usdc.balanceOf(seeder2), 200);
    }

    function test_claim_signatureSecurity_malleability_order_dup_unauth_bounds() public {
        bytes32 id = _createDefaultBounty(keccak256("sigsec"), 1000, 3, 2);
        bytes32 digest = escrow.voucherDigest(id, seeder1, 100);
        (uint8 v0, bytes32 r0, bytes32 s0) = vm.sign(verifierPks[0], digest);
        (uint8 v1, bytes32 r1, bytes32 s1) = vm.sign(verifierPks[1], digest);

        // 1. High-s malleable signature rejected
        bytes[] memory sigs = new bytes[](2);
        sigs[0] = abi.encodePacked(r0, bytes32(SECP256K1_N - uint256(s0)), v0 == 27 ? uint8(28) : uint8(27));
        sigs[1] = abi.encodePacked(r1, s1, v1);
        vm.expectRevert(ShardBeeEscrow.InvalidSignature.selector);
        escrow.claim(id, seeder1, 100, sigs);

        // 2. Bad v (0/1) rejected
        sigs[0] = abi.encodePacked(r0, s0, uint8(v0 - 27));
        vm.expectRevert(ShardBeeEscrow.InvalidSignature.selector);
        escrow.claim(id, seeder1, 100, sigs);

        // 3. Wrong length (64 bytes) rejected
        sigs[0] = abi.encodePacked(r0, s0);
        vm.expectRevert(ShardBeeEscrow.InvalidSignature.selector);
        escrow.claim(id, seeder1, 100, sigs);

        // 4. Duplicate signer rejected
        sigs[0] = abi.encodePacked(r0, s0, v0);
        sigs[1] = abi.encodePacked(r0, s0, v0);
        vm.expectRevert(ShardBeeEscrow.InvalidSignature.selector);
        escrow.claim(id, seeder1, 100, sigs);

        // 5. Unsorted signers rejected (valid signers in descending order)
        sigs[0] = abi.encodePacked(r1, s1, v1);
        sigs[1] = abi.encodePacked(r0, s0, v0);
        vm.expectRevert(ShardBeeEscrow.InvalidSignature.selector);
        escrow.claim(id, seeder1, 100, sigs);

        // 6. Unauthorized signer rejected
        sigs[0] = abi.encodePacked(r0, s0, v0);
        sigs[1] = _signDigest(verifierPks[5], digest);
        vm.expectRevert(ShardBeeEscrow.InvalidSignature.selector);
        escrow.claim(id, seeder1, 100, sigs);

        // 7. Fewer than threshold rejected
        bytes[] memory tooFew = new bytes[](1);
        tooFew[0] = abi.encodePacked(r0, s0, v0);
        vm.expectRevert(ShardBeeEscrow.InvalidSignature.selector);
        escrow.claim(id, seeder1, 100, tooFew);

        // 8. More than verifiers.length rejected
        bytes[] memory tooMany = new bytes[](4);
        tooMany[0] = abi.encodePacked(r0, s0, v0);
        tooMany[1] = abi.encodePacked(r1, s1, v1);
        tooMany[2] = _signDigest(verifierPks[2], digest);
        tooMany[3] = _signDigest(verifierPks[3], digest);
        vm.expectRevert(ShardBeeEscrow.InvalidSignature.selector);
        escrow.claim(id, seeder1, 100, tooMany);
    }

    function test_claim_replayProtection_crossChain_crossBounty_crossContract_crossSeeder() public {
        bytes32 id = _createDefaultBounty(keccak256("replay-1"), 1000, 3, 2);
        bytes32 id2 = _createDefaultBounty(keccak256("replay-2"), 1000, 3, 2);
        uint256[] memory idx = new uint256[](2);
        idx[0] = 0;
        idx[1] = 1;
        bytes[] memory validSigs = _signVoucher(id, seeder1, 100, idx);

        // Cross-chain replay rejected (dynamic DOMAIN_SEPARATOR!)
        bytes32 baseDomain = escrow.DOMAIN_SEPARATOR();
        vm.chainId(42161);
        assertTrue(escrow.DOMAIN_SEPARATOR() != baseDomain, "domain must change on chainId");
        vm.expectRevert(ShardBeeEscrow.InvalidSignature.selector);
        escrow.claim(id, seeder1, 100, validSigs);
        vm.chainId(8453);

        // Cross-contract replay rejected
        ShardBeeEscrow otherEscrow = new ShardBeeEscrow();
        vm.startPrank(sponsor);
        usdc.approve(address(otherEscrow), 1000);
        bytes32 otherId = otherEscrow.createBounty(
            keccak256("replay-1"), address(usdc), 1000, uint64(block.timestamp + 30 days), _sliceVerifiers(3), 2
        );
        vm.stopPrank();
        assertEq(otherId, id);
        vm.expectRevert(ShardBeeEscrow.InvalidSignature.selector);
        otherEscrow.claim(otherId, seeder1, 100, validSigs);

        // Cross-bounty and cross-seeder replay rejected
        vm.expectRevert(ShardBeeEscrow.InvalidSignature.selector);
        escrow.claim(id2, seeder1, 100, validSigs);
        vm.expectRevert(ShardBeeEscrow.InvalidSignature.selector);
        escrow.claim(id, seeder2, 100, validSigs);

        // Invalid seeder (0 or escrow itself) & unknown bounty rejected
        vm.expectRevert(ShardBeeEscrow.InvalidSeeder.selector);
        escrow.claim(id, address(0), 100, validSigs);
        vm.expectRevert(ShardBeeEscrow.InvalidSeeder.selector);
        escrow.claim(id, address(escrow), 100, validSigs);
        vm.expectRevert(ShardBeeEscrow.BountyNotFound.selector);
        escrow.claim(keccak256("missing"), seeder1, 100, validSigs);

        // Valid sigs succeed on intended chain/contract/bounty/seeder
        assertEq(escrow.claim(id, seeder1, 100, validSigs), 100);
    }

    function test_claim_and_reclaim_disjointBoundary() public {
        bytes32 id = _createDefaultBounty(keccak256("boundary"), 1000, 1, 1);
        (, uint64 dl,,,,,) = escrow.getBounty(id);

        uint256[] memory idx = new uint256[](1);
        idx[0] = 0;

        // At exact claimDeadline: claim succeeds, reclaim reverts!
        vm.warp(dl);
        vm.prank(sponsor);
        vm.expectRevert(ShardBeeEscrow.ClaimWindowOpen.selector);
        escrow.reclaim(id);

        assertEq(escrow.claim(id, seeder1, 400, _signVoucher(id, seeder1, 400, idx)), 400);

        // At claimDeadline + 1: claim reverts, non-sponsor reclaim reverts, sponsor reclaim succeeds!
        vm.warp(dl + 1);
        bytes[] memory lateSigs = _signVoucher(id, seeder1, 600, idx);
        vm.expectRevert(ShardBeeEscrow.ClaimWindowClosed.selector);
        escrow.claim(id, seeder1, 600, lateSigs);

        vm.prank(relayer);
        vm.expectRevert(ShardBeeEscrow.Unauthorized.selector);
        escrow.reclaim(id);

        uint256 sponsorBefore = usdc.balanceOf(sponsor);
        vm.prank(sponsor);
        vm.expectEmit(true, true, false, true);
        emit ShardBeeEscrow.Reclaimed(id, sponsor, 600);
        uint256 refunded = escrow.reclaim(id);
        assertEq(refunded, 600);
        assertEq(usdc.balanceOf(sponsor), sponsorBefore + 600);

        // Second reclaim reverts
        vm.prank(sponsor);
        vm.expectRevert(ShardBeeEscrow.NothingToReclaim.selector);
        escrow.reclaim(id);
    }

    function test_reentrancyBlockedOnCreateClaimAndReclaim() public {
        MockReentrantERC20 tok = new MockReentrantERC20();
        tok.mint(sponsor, 10_000);
        address[] memory vs = _sliceVerifiers(1);
        uint64 dl = uint64(block.timestamp + 10 days);

        // 1. Reenter createBounty during createBounty
        bytes memory reenterCreate = abi.encodeWithSelector(
            ShardBeeEscrow.createBounty.selector,
            keccak256("reenter-2"),
            address(tok),
            500,
            dl,
            vs,
            uint8(1)
        );
        tok.arm(address(escrow), reenterCreate);
        vm.startPrank(sponsor);
        tok.approve(address(escrow), 5000);
        bytes32 id = escrow.createBounty(keccak256("reenter-1"), address(tok), 1000, dl, vs, 1);
        vm.stopPrank();
        assertTrue(tok.reentered(), "expected reenter attempt on create");
        assertTrue(!tok.reenterSucceeded(), "reenter create must fail");
        assertEq(bytes4(tok.reenterReturnData()), ShardBeeEscrow.Reentrant.selector);

        // 2. Reenter claim during claim
        uint256[] memory idx = new uint256[](1);
        idx[0] = 0;
        bytes[] memory sigs1 = _signVoucher(id, seeder1, 300, idx);
        bytes[] memory sigs2 = _signVoucher(id, seeder1, 600, idx);
        tok.arm(address(escrow), abi.encodeWithSelector(ShardBeeEscrow.claim.selector, id, seeder1, 600, sigs2));
        assertEq(escrow.claim(id, seeder1, 300, sigs1), 300);
        assertTrue(tok.reentered(), "expected reenter attempt on claim");
        assertTrue(!tok.reenterSucceeded(), "reenter claim must fail");
        assertEq(bytes4(tok.reenterReturnData()), ShardBeeEscrow.Reentrant.selector);

        // 3. Reenter reclaim during reclaim
        vm.warp(dl + 1);
        tok.arm(address(escrow), abi.encodeWithSelector(ShardBeeEscrow.reclaim.selector, id));
        vm.prank(sponsor);
        assertEq(escrow.reclaim(id), 700);
        assertTrue(tok.reentered(), "expected reenter attempt on reclaim");
        assertTrue(!tok.reenterSucceeded(), "reenter reclaim must fail");
        assertEq(bytes4(tok.reenterReturnData()), ShardBeeEscrow.Reentrant.selector);
    }

    function test_unsolicitedDonationDoesNotCorruptAccounting() public {
        bytes32 id = _createDefaultBounty(keccak256("donate"), 1000, 1, 1);
        usdc.mint(address(escrow), 9999);
        (,,,, uint256 dep, uint256 rem,) = escrow.getBounty(id);
        assertEq(dep, 1000);
        assertEq(rem, 1000);

        vm.warp(block.timestamp + 30 days + 1);
        vm.prank(sponsor);
        uint256 refunded = escrow.reclaim(id);
        assertEq(refunded, 1000);
        assertEq(usdc.balanceOf(address(escrow)), 9999);
    }

    // -------------------------------------------------------------------------
    // Deploy.s.sol CREATE2 test
    // -------------------------------------------------------------------------

    function test_deployScript_create2DeterministicAndIdempotent() public {
        Deploy deployer = new Deploy();
        assertEq(deployer.CREATE2_SALT(), keccak256("ShardBeeEscrow:v1"));
        assertEq(deployer.CREATE2_PROXY(), 0x4e59b44847b379578588920cA78FbF26c0B4956C);

        // Ensure Arachnid proxy bytecode is present in EVM (predeployed in Foundry, etch fallback just in case).
        if (deployer.CREATE2_PROXY().code.length == 0) {
            vm.etch(
                deployer.CREATE2_PROXY(),
                hex"7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe03601600081602082378035828234f58015156039578182fd5b8082525050506014600cf3"
            );
        }

        address expected = deployer.predictedAddress();
        ShardBeeEscrow deployed1 = deployer.deploy();
        assertEq(address(deployed1), expected);
        assertTrue(address(deployed1).code.length > 0);

        // Idempotent second call returns exact same address
        ShardBeeEscrow deployed2 = deployer.deploy();
        assertEq(address(deployed2), expected);

        // Dynamic DOMAIN_SEPARATOR across Base, Arbitrum, Polygon
        vm.chainId(8453);
        bytes32 dBase = deployed1.DOMAIN_SEPARATOR();
        vm.chainId(42161);
        bytes32 dArb = deployed1.DOMAIN_SEPARATOR();
        vm.chainId(137);
        bytes32 dPoly = deployed1.DOMAIN_SEPARATOR();
        assertTrue(dBase != dArb && dArb != dPoly && dBase != dPoly);
    }

    // -------------------------------------------------------------------------
    // Fuzz tests (5,000 runs configured in foundry.toml)
    // -------------------------------------------------------------------------

    function testFuzz_createClaimReclaimConservation(
        bytes32 salt,
        uint96 rawDeposit,
        uint32 rawWindow,
        uint96 rawClaim1,
        uint96 rawClaim2,
        uint8 rawThreshold
    ) public {
        uint256 deposit = bound(uint256(rawDeposit), 1, 1e12);
        uint64 deadline = uint64(block.timestamp + bound(uint256(rawWindow), 1, 730 days));
        uint8 threshold = uint8(bound(uint256(rawThreshold), 1, 3));

        bytes32 id;
        {
            usdc.mint(sponsor, deposit);
            vm.startPrank(sponsor);
            usdc.approve(address(escrow), deposit);
            id = escrow.createBounty(salt, address(usdc), deposit, deadline, _sliceVerifiers(3), threshold);
            vm.stopPrank();
        }

        uint256 expectedRem = deposit;
        {
            uint256[] memory idx = new uint256[](threshold);
            for (uint256 i; i < threshold; ++i) {
                idx[i] = i;
            }
            uint256 c1 = bound(uint256(rawClaim1), 0, expectedRem);
            if (c1 > 0) {
                assertEq(escrow.claim(id, seeder1, c1, _signVoucher(id, seeder1, c1, idx)), c1);
                expectedRem -= c1;
            }
            uint256 c2 = bound(uint256(rawClaim2), 0, expectedRem);
            if (c2 > 0) {
                assertEq(escrow.claim(id, seeder2, c2, _signVoucher(id, seeder2, c2, idx)), c2);
                expectedRem -= c2;
            }
        }

        {
            (,,,, uint256 dep, uint256 rem,) = escrow.getBounty(id);
            assertEq(dep, deposit);
            assertEq(rem, expectedRem);
        }

        vm.warp(uint256(deadline) + 1);
        uint256 refunded;
        if (expectedRem > 0) {
            vm.prank(sponsor);
            refunded = escrow.reclaim(id);
            assertEq(refunded, expectedRem);
        } else {
            vm.prank(sponsor);
            vm.expectRevert(ShardBeeEscrow.NothingToReclaim.selector);
            escrow.reclaim(id);
        }

        (,,,,, uint256 finalRem,) = escrow.getBounty(id);
        assertEq(finalRem, 0);
        assertEq(escrow.claimed(id, seeder1) + escrow.claimed(id, seeder2) + refunded + finalRem, deposit);
    }

    function testFuzz_rejectsHighSAndMalformedSigs(uint256 amountSeed, uint256 randomS) public {
        bytes32 id = _createDefaultBounty(keccak256(abi.encode("fuzz-sig", amountSeed)), 10_000, 1, 1);
        uint256 amt = bound(amountSeed, 1, 10_000);
        bytes32 digest = escrow.voucherDigest(id, seeder1, amt);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(verifierPks[0], digest);

        // Malleated high-s must always revert
        bytes32 highS = bytes32(SECP256K1_N - uint256(s));
        bytes[] memory sigs = new bytes[](1);
        sigs[0] = abi.encodePacked(r, highS, v == 27 ? uint8(28) : uint8(27));
        vm.expectRevert(ShardBeeEscrow.InvalidSignature.selector);
        escrow.claim(id, seeder1, amt, sigs);

        // Arbitrary high-s (> HALF_N) must always revert
        uint256 halfN = 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;
        uint256 badS = bound(randomS, halfN + 1, type(uint256).max);
        sigs[0] = abi.encodePacked(r, bytes32(badS), v);
        vm.expectRevert(ShardBeeEscrow.InvalidSignature.selector);
        escrow.claim(id, seeder1, amt, sigs);
    }
}

/// @notice Multi-bounty stateful handler for Foundry invariant testing (D2).
contract EscrowHandler is TestBase {
    ShardBeeEscrow public immutable escrow;
    MockERC20 public immutable tokenA;
    MockVoidERC20 public immutable tokenB;

    address[3] public sponsors;
    address[3] public seeders;
    uint256[3] public verifierPks;
    address[3] public verifierAddrs;

    bytes32[] public bountyIds;
    mapping(bytes32 => address) public bountyToken;
    mapping(bytes32 => uint256) public ghostDeposited;
    mapping(bytes32 => uint256) public ghostRefunded;
    mapping(bytes32 => mapping(address => uint256)) public ghostClaimed;
    mapping(address => uint256) public ghostDonations;
    uint256 public saltNonce;

    constructor(ShardBeeEscrow _escrow, MockERC20 _tokenA, MockVoidERC20 _tokenB) {
        escrow = _escrow;
        tokenA = _tokenA;
        tokenB = _tokenB;

        sponsors = [address(0x1001), address(0x1002), address(0x1003)];
        seeders = [address(0x2001), address(0x2002), address(0x2003)];

        uint256[3] memory pks = [uint256(501), 502, 503];
        address[3] memory addrs = [vm.addr(pks[0]), vm.addr(pks[1]), vm.addr(pks[2])];
        for (uint256 i; i < 3; ++i) {
            for (uint256 j = i + 1; j < 3; ++j) {
                if (addrs[j] < addrs[i]) {
                    (addrs[i], addrs[j]) = (addrs[j], addrs[i]);
                    (pks[i], pks[j]) = (pks[j], pks[i]);
                }
            }
        }
        verifierPks = pks;
        verifierAddrs = addrs;
    }

    function bountyCount() external view returns (uint256) {
        return bountyIds.length;
    }

    function createBounty(uint256 sponsorIdx, uint256 tokenPick, uint256 rawAmount, uint256 rawWindow, uint256 rawThr)
        external
    {
        if (bountyIds.length >= 12) return;
        address sp = sponsors[sponsorIdx % sponsors.length];
        bool useA = (tokenPick % 2) == 0;
        address tok = useA ? address(tokenA) : address(tokenB);
        uint256 amount = bound(rawAmount, 1, 10_000_000);
        uint64 dl = uint64(block.timestamp + bound(rawWindow, 1 hours, 90 days));
        uint8 thr = uint8(bound(rawThr, 1, 3));

        address[] memory vs = new address[](3);
        vs[0] = verifierAddrs[0];
        vs[1] = verifierAddrs[1];
        vs[2] = verifierAddrs[2];

        bytes32 salt = keccak256(abi.encode("inv", ++saltNonce));
        vm.startPrank(sp);
        if (useA) {
            tokenA.mint(sp, amount);
            tokenA.approve(address(escrow), amount);
        } else {
            tokenB.mint(sp, amount);
            tokenB.approve(address(escrow), amount);
        }
        bytes32 id = escrow.createBounty(salt, tok, amount, dl, vs, thr);
        vm.stopPrank();

        bountyIds.push(id);
        bountyToken[id] = tok;
        ghostDeposited[id] = amount;
    }

    function claimMilestone(uint256 bountyPick, uint256 seederPick, uint256 rawDelta) external {
        if (bountyIds.length == 0) return;
        uint256 idx = bountyPick % bountyIds.length;
        bytes32 id = bountyIds[idx];
        address seeder = seeders[seederPick % seeders.length];

        (, uint64 dl, uint8 thr,,, uint256 rem,) = escrow.getBounty(id);
        if (block.timestamp > dl || rem == 0) return;

        uint256 delta = bound(rawDelta, 1, rem);
        uint256 prev = escrow.claimed(id, seeder);
        uint256 cumulative = prev + delta;

        // Snapshot other bounties to verify isolation (D2).
        bytes32 otherId = bountyIds[(idx + 1) % bountyIds.length];
        (,,,,, uint256 otherRemBefore,) = escrow.getBounty(otherId);

        bytes32 digest = escrow.voucherDigest(id, seeder, cumulative);
        bytes[] memory sigs = new bytes[](thr);
        for (uint256 i; i < thr; ++i) {
            (uint8 v, bytes32 r, bytes32 s) = vm.sign(verifierPks[i], digest);
            sigs[i] = abi.encodePacked(r, s, v);
        }

        uint256 paid = escrow.claim(id, seeder, cumulative, sigs);
        assertEq(paid, delta, "claim delta mismatch");
        assertTrue(cumulative >= ghostClaimed[id][seeder], "claimed decreased");
        ghostClaimed[id][seeder] = cumulative;

        if (otherId != id) {
            (,,,,, uint256 otherRemAfter,) = escrow.getBounty(otherId);
            assertEq(otherRemAfter, otherRemBefore, "cross-bounty contamination");
        }
    }

    function reclaimBounty(uint256 bountyPick) external {
        if (bountyIds.length == 0) return;
        bytes32 id = bountyIds[bountyPick % bountyIds.length];
        (address sp, uint64 dl,,,, uint256 rem,) = escrow.getBounty(id);
        if (block.timestamp <= dl || rem == 0) return;

        vm.prank(sp);
        uint256 refunded = escrow.reclaim(id);
        assertEq(refunded, rem, "reclaim mismatch");
        ghostRefunded[id] += refunded;
    }

    function donateTokens(uint256 tokenPick, uint256 rawAmount) external {
        uint256 amount = bound(rawAmount, 1, 100_000);
        if ((tokenPick % 2) == 0) {
            tokenA.mint(address(escrow), amount);
            ghostDonations[address(tokenA)] += amount;
        } else {
            tokenB.mint(address(escrow), amount);
            ghostDonations[address(tokenB)] += amount;
        }
    }

    function warpForward(uint256 rawSeconds) external {
        uint256 step = bound(rawSeconds, 1, 15 days);
        vm.warp(block.timestamp + step);
    }
}

contract ShardBeeEscrowInvariantTest is TestBase {
    ShardBeeEscrow internal escrow;
    MockERC20 internal tokenA;
    MockVoidERC20 internal tokenB;
    EscrowHandler internal handler;

    function setUp() public {
        vm.warp(1_700_000_000);
        vm.chainId(8453);
        escrow = new ShardBeeEscrow();
        tokenA = new MockERC20();
        tokenB = new MockVoidERC20();
        handler = new EscrowHandler(escrow, tokenA, tokenB);
        targetContract(address(handler));
    }

    function invariant_conservationAndSolvencyAndMonotonicity() public view {
        uint256 count = handler.bountyCount();
        uint256 sumRemA;
        uint256 sumRemB;

        for (uint256 i; i < count; ++i) {
            bytes32 id = handler.bountyIds(i);
            (,,,, uint256 dep, uint256 rem,) = escrow.getBounty(id);
            assertEq(dep, handler.ghostDeposited(id), "deposited mismatch");

            uint256 sumClaimed;
            for (uint256 s; s < 3; ++s) {
                address seeder = handler.seeders(s);
                uint256 c = escrow.claimed(id, seeder);
                assertEq(c, handler.ghostClaimed(id, seeder), "claimed tracking mismatch");
                sumClaimed += c;
            }
            uint256 refunded = handler.ghostRefunded(id);
            assertEq(sumClaimed + refunded + rem, dep, "conservation invariant broken");

            if (handler.bountyToken(id) == address(tokenA)) {
                sumRemA += rem;
            } else {
                sumRemB += rem;
            }
        }

        assertGe(tokenA.balanceOf(address(escrow)), sumRemA, "tokenA solvency broken");
        assertGe(tokenB.balanceOf(address(escrow)), sumRemB, "tokenB solvency broken");
        assertEq(
            tokenA.balanceOf(address(escrow)),
            sumRemA + handler.ghostDonations(address(tokenA)),
            "tokenA exact balance mismatch"
        );
        assertEq(
            tokenB.balanceOf(address(escrow)),
            sumRemB + handler.ghostDonations(address(tokenB)),
            "tokenB exact balance mismatch"
        );
    }
}
