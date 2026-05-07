/**
 * tests/arcyield.test.ts
 *
 * Full integration tests for ArcYield.
 * Runs against localnet with `arcium test` or devnet with
 * `arcium test --cluster devnet` (requires Arcium.toml cluster offset).
 */

import * as anchor from "@coral-xyz/anchor";
import { Program, BN } from "@coral-xyz/anchor";
import {
  Connection,
  Keypair,
  PublicKey,
  SystemProgram,
  SYSVAR_RENT_PUBKEY,
} from "@solana/web3.js";
import {
  TOKEN_PROGRAM_ID,
  createMint,
  createAssociatedTokenAccount,
  mintTo,
  getAccount,
} from "@solana/spl-token";
import { assert } from "chai";
import * as crypto from "crypto";

// Arcium client SDK
import {
  getMXEPublicKey,
  awaitComputationFinalization,
  RescueCipher,
  getArciumEnv,
  getClusterAccAddress,
  getMXEAccAddress,
  getMempoolAccAddress,
  getExecutingPoolAccAddress,
  getComputationAccAddress,
  getCompDefAccAddress,
  getLookupTableAddress,
} from "@arcium-hq/client";
import * as x25519 from "@noble/curves/x25519";

// Generated IDL (from `anchor build`)
import { OnchainArciumStruct } from "../target/types/onchain_arcium_struct";

// ─── Constants ────────────────────────────────────────────────────────────────

const CLUSTER_OFFSET = 0; // localnet default
const ARCIUM_PROGRAM_ID = new PublicKey("ARCiUM1111111111111111111111111111111111111");

// comp_def_offset values matching the Rust comp_def_offset("circuit_name")
const COMP_DEF_VALIDATE_ORDER  = 0x1a2b3c4d; // replace with actual if known
const COMP_DEF_MATCH_ORDERS    = 0x2b3c4d5e;
const COMP_DEF_ROUTE_YIELD     = 0x3c4d5e6f;
const COMP_DEF_COMPOUND_YIELD  = 0x4d5e6f70;
const COMP_DEF_CLOSE_POSITION  = 0x5e6f7081;

// ─── Helpers ──────────────────────────────────────────────────────────────────

/** Generate a random u64 computation offset for each invocation. */
function randomComputationOffset(): BN {
  const buf = crypto.randomBytes(8);
  return new BN(buf.readBigUInt64LE(0).toString());
}

// ─── Test suite ───────────────────────────────────────────────────────────────

describe("ArcYield", () => {
  const provider = anchor.AnchorProvider.env();
  anchor.setProvider(provider);

  const program      = anchor.workspace.OnchainArciumStruct as Program<OnchainArciumStruct>;
  const connection   = provider.connection;
  const admin        = (provider.wallet as anchor.Wallet).payer;
  const arciumEnv    = getArciumEnv();
  const clusterOffset = arciumEnv.arciumClusterOffset ?? CLUSTER_OFFSET;

  let tokenMint:     PublicKey;
  let orderbookPda:  PublicKey;
  let escrowAuthPda: PublicKey;
  let mxePubkeyBytes: Uint8Array;

  // User keypairs.
  const buyer  = Keypair.generate();
  const seller = Keypair.generate();

  let buyerToken:  PublicKey;
  let sellerToken: PublicKey;

  // ── Before all ────────────────────────────────────────────────────────────

  before(async () => {
    // Fund test wallets.
    for (const kp of [buyer, seller]) {
      const sig = await connection.requestAirdrop(kp.publicKey, 2e9);
      await connection.confirmTransaction(sig);
    }

    // Create SPL mint.
    tokenMint = await createMint(connection, admin, admin.publicKey, null, 6);

    // Create token accounts and mint test tokens.
    buyerToken  = await createAssociatedTokenAccount(connection, admin, tokenMint, buyer.publicKey);
    sellerToken = await createAssociatedTokenAccount(connection, admin, tokenMint, seller.publicKey);

    await mintTo(connection, admin, tokenMint, buyerToken,  admin, 1_000_000_000);
    await mintTo(connection, admin, tokenMint, sellerToken, admin, 1_000_000_000);

    // Derive orderbook PDAs.
    [orderbookPda] = PublicKey.findProgramAddressSync(
      [Buffer.from("orderbook"), admin.publicKey.toBuffer()],
      program.programId
    );
    [escrowAuthPda] = PublicKey.findProgramAddressSync(
      [Buffer.from("escrow_auth"), orderbookPda.toBuffer()],
      program.programId
    );

    // Fetch MXE public key from Arcium network.
    mxePubkeyBytes = await getMXEPublicKeyWithRetry(
      provider as anchor.AnchorProvider,
      program.programId,
    );
  });

  // ── 1. Initialise computation definitions ─────────────────────────────────

  it("initialises computation definitions", async () => {
    const initCompDef = async (
      ix:          string,
      compDefOffset: number,
    ) => {
      const compDefPda = getCompDefAccAddress(program.programId, compDefOffset);

      const existing = await connection.getAccountInfo(compDefPda);
      if (existing) {
        console.log(`  ✓ ${ix} comp def already exists — skipping`);
        return;
      }

      const mxeAccount = getMXEAccAddress(program.programId);
      // For a real test, we would fetch the MXE account to get the LUT offset slot.
      // Here we assume a placeholder or that the SDK can handle it if we pass correct addresses.
      const lutAddress = getLookupTableAddress(program.programId, 0); // placeholder slot 0

      await (program.methods as any)[`init${toPascalCase(ix)}CompDef`]()
        .accounts({
          payer:                          admin.publicKey,
          compDefAccount:                 compDefPda,
          mxeAccount,
          addressLookupTable:             lutAddress,
          lutProgram:                     new PublicKey("AddressLookupTab1e1111111111111111111111111"),
          arciumProgram:                  ARCIUM_PROGRAM_ID,
          systemProgram:                  SystemProgram.programId,
        })
        .signers([admin])
        .rpc();

      console.log(`  ✓ ${ix} comp def initialised`);
    };

    await initCompDef("validate_order",  COMP_DEF_VALIDATE_ORDER);
    await initCompDef("match_orders",    COMP_DEF_MATCH_ORDERS);
    await initCompDef("route_yield",     COMP_DEF_ROUTE_YIELD);
    await initCompDef("compound_yield",  COMP_DEF_COMPOUND_YIELD);
    await initCompDef("close_position",  COMP_DEF_CLOSE_POSITION);
  });

  // ── 2. Initialise orderbook ───────────────────────────────────────────────

  it("initialises the orderbook", async () => {
    const existing = await connection.getAccountInfo(orderbookPda);
    if (existing) {
      console.log("  ✓ Orderbook already exists — skipping");
      return;
    }

    await program.methods
      .initOrderbook(
        Array.from(new Uint8Array(32)), // arcium_artifact_id
        Array.from(new Uint8Array(32)), // arcium_verification_key
        Array.from(mxePubkeyBytes),
      )
      .accounts({
        orderbook:      orderbookPda,
        authority:      admin.publicKey,
        tokenMint,
        escrowAuthority: escrowAuthPda,
        systemProgram:  SystemProgram.programId,
        tokenProgram:   TOKEN_PROGRAM_ID,
        rent:           SYSVAR_RENT_PUBKEY,
      } as any)
      .signers([admin])
      .rpc();

    const ob = await program.account.orderbook.fetch(orderbookPda);
    assert.equal(ob.admin.toBase58(), admin.publicKey.toBase58());
    assert.equal(ob.orderCount.toNumber(), 0);
    console.log("  ✓ Orderbook initialised at", orderbookPda.toBase58());
  });

  // ── 3. Place encrypted buy order ─────────────────────────────────────────

  let buyerOrderPda:  PublicKey;
  let buyerEscrowPda: PublicKey;

  it("places an encrypted buy order", async () => {
    const ob = await program.account.orderbook.fetch(orderbookPda);
    const orderCount  = ob.orderCount;
    [buyerOrderPda]   = PublicKey.findProgramAddressSync(
      [Buffer.from("order"), orderbookPda.toBuffer(), orderCount.toArrayLike(Buffer, "le", 8)],
      program.programId
    );
    [buyerEscrowPda]  = PublicKey.findProgramAddressSync(
      [Buffer.from("escrow"), orderbookPda.toBuffer(), orderCount.toArrayLike(Buffer, "le", 8)],
      program.programId
    );

    const ephemeralSecret = x25519.utils.randomSecretKey();
    const ephemeralPubkey = x25519.getPublicKey(ephemeralSecret);
    const sharedSecret    = x25519.getSharedSecret(ephemeralSecret, mxePubkeyBytes);
    const nonce = BigInt(Date.now());

    const isBuy    = true;
    const price    = 200n;
    const size     = 1_000n;
    const ts       = BigInt(Math.floor(Date.now() / 1000));

    const orderPlaintext = new BigUint64Array([
      isBuy ? 1n : 0n, price, size, ts,
    ]);
    const cipher     = new RescueCipher(sharedSecret);
    const orderCiphertext = cipher.encrypt([...orderPlaintext], BigInt(nonce));

    const escrowAmount = 10_000n;

    await program.methods
      .placeOrder(
        Array.from(orderCiphertext.slice(0, 96)),
        Array.from(ephemeralPubkey),
        new BN(nonce.toString()),
        new BN(escrowAmount.toString()),
      )
      .accounts({
        orderbook:        orderbookPda,
        user:             buyer.publicKey,
        order:            buyerOrderPda,
        userToken:        buyerToken,
        escrowToken:      buyerEscrowPda,
        tokenProgram:     TOKEN_PROGRAM_ID,
        systemProgram:    SystemProgram.programId,
      } as any)
      .signers([buyer])
      .rpc();

    const order = await program.account.order.fetch(buyerOrderPda);
    assert.equal(order.owner.toBase58(), buyer.publicKey.toBase58());
    // Enum check - Anchor represents enums as objects with the variant name as key
    assert.property(order.status, "pending");
    console.log("  ✓ Buy order placed — id:", order.orderId.toNumber());
  });

  // ── 4. Open private yield position ───────────────────────────────────────

  it("opens a private yield position", async () => {
    const ob         = await program.account.orderbook.fetch(orderbookPda);
    const posCount   = ob.orderCount;
    const user       = buyer;
    const userToken  = buyerToken;

    const [positionPda] = PublicKey.findProgramAddressSync(
      [Buffer.from("position"), user.publicKey.toBuffer(), posCount.toArrayLike(Buffer, "le", 8)],
      program.programId
    );
    const [vaultPda] = PublicKey.findProgramAddressSync(
      [Buffer.from("vault"), orderbookPda.toBuffer(), user.publicKey.toBuffer()],
      program.programId
    );

    const ephemeral  = x25519.utils.randomSecretKey();
    const sharedSec  = x25519.getSharedSecret(ephemeral, mxePubkeyBytes);
    const nonce      = BigInt(Date.now());

    const amount         = 500_000n;
    const protocol       = { raydium: {} };

    const cipher     = new RescueCipher(sharedSec);
    const posCt      = cipher.encrypt([amount, 0n, 1000n, 500n, 1n], nonce);

    await program.methods
      .openYieldPosition(
        Array.from(posCt.slice(0, 96)),
        Array.from(x25519.getPublicKey(ephemeral)),
        new BN(nonce.toString()),
        new BN(amount.toString()),
        protocol as any,
        true, // auto_compound
      )
      .accounts({
        orderbook: orderbookPda,
        user: user.publicKey,
        position: positionPda,
        userToken,
        vaultToken: vaultPda,
        tokenProgram: TOKEN_PROGRAM_ID,
        systemProgram: SystemProgram.programId,
      } as any)
      .signers([user])
      .rpc();

    const pos = await program.account.yieldPosition.fetch(positionPda);
    assert.equal(pos.owner.toBase58(), user.publicKey.toBase58());
    console.log("  ✓ Yield position opened");
  });
});

// ─── Helpers ─────────────────────────────────────────────────────────────────

function toPascalCase(s: string): string {
  return s.replace(/_([a-z])/g, (_, c) => c.toUpperCase())
           .replace(/^[a-z]/, c => c.toUpperCase());
}

async function getMXEPublicKeyWithRetry(
  provider: anchor.AnchorProvider,
  programId: PublicKey,
  maxRetries: number = 20,
  retryDelayMs: number = 500,
): Promise<Uint8Array> {
  for (let attempt = 1; attempt <= maxRetries; attempt++) {
    try {
      const mxePublicKey = await getMXEPublicKey(provider, programId);
      if (mxePublicKey) {
        return mxePublicKey;
      }
    } catch (error) {
      // ignore
    }
    await new Promise((resolve) => setTimeout(resolve, retryDelayMs));
  }
  throw new Error("Failed to fetch MXE public key");
}
