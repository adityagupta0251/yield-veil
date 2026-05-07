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

// comp_def_offset values matching the Rust constants
const COMP_DEF_VALIDATE_ORDER  = 0x1a2b3c4d;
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

/** Encrypt a single u64 field for an Arcium computation argument. */
function encryptU64(
  value:        bigint,
  sharedSecret: Uint8Array,
  nonce:        bigint,
): Uint8Array {
  const cipher    = new RescueCipher(sharedSecret);
  const plaintext = [value];
  return cipher.encrypt(plaintext, nonce)[0];
}

/** Encrypt a bool as u64 (0 or 1). */
function encryptBool(
  value:        boolean,
  sharedSecret: Uint8Array,
  nonce:        bigint,
): Uint8Array {
  return encryptU64(value ? 1n : 0n, sharedSecret, nonce);
}

/** Encrypt a [u8; 32] pubkey. */
function encryptBytes32(
  bytes:        Uint8Array,
  sharedSecret: Uint8Array,
  nonce:        bigint,
): Uint8Array {
  const cipher = new RescueCipher(sharedSecret);
  const fields: bigint[] = [];
  for (let i = 0; i < 4; i++) {
    const chunk = bytes.slice(i * 8, (i + 1) * 8);
    fields.push(Buffer.from(chunk).readBigUInt64LE(0));
  }
  return cipher.encrypt(fields, nonce)[0];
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
    for (const kp of [buyer, seller]) {
      const sig = await connection.requestAirdrop(kp.publicKey, 2e9);
      await connection.confirmTransaction(sig);
    }

    tokenMint = await createMint(connection, admin, admin.publicKey, null, 6);
    buyerToken  = await createAssociatedTokenAccount(connection, admin, tokenMint, buyer.publicKey);
    sellerToken = await createAssociatedTokenAccount(connection, admin, tokenMint, seller.publicKey);

    await mintTo(connection, admin, tokenMint, buyerToken,  admin, 1_000_000_000);
    await mintTo(connection, admin, tokenMint, sellerToken, admin, 1_000_000_000);

    [orderbookPda] = PublicKey.findProgramAddressSync(
      [Buffer.from("orderbook"), admin.publicKey.toBuffer()],
      program.programId
    );
    [escrowAuthPda] = PublicKey.findProgramAddressSync(
      [Buffer.from("escrow_auth"), orderbookPda.toBuffer()],
      program.programId
    );

    mxePubkeyBytes = await getMXEPublicKeyWithRetry(
      provider as anchor.AnchorProvider,
      program.programId,
    );
  });

  it("initialises computation definitions", async () => {
    const initCompDef = async (
      ix:          string,
      compDefOffset: number,
    ) => {
      const compDefPda = getCompDefAccAddress(program.programId, compDefOffset);
      const existing = await connection.getAccountInfo(compDefPda);
      if (existing) return;

      const mxeAccount = getMXEAccAddress(program.programId);
      const lutAddress = getLookupTableAddress(program.programId, 0);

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
    };

    await initCompDef("validate_order",  COMP_DEF_VALIDATE_ORDER);
    await initCompDef("match_orders",    COMP_DEF_MATCH_ORDERS);
    await initCompDef("route_yield",     COMP_DEF_ROUTE_YIELD);
    await initCompDef("compound_yield",  COMP_DEF_COMPOUND_YIELD);
    await initCompDef("close_position",  COMP_DEF_CLOSE_POSITION);
  });

  it("initialises the orderbook", async () => {
    const existing = await connection.getAccountInfo(orderbookPda);
    if (existing) return;

    await program.methods
      .initOrderbook(
        Array.from(new Uint8Array(32)),
        Array.from(new Uint8Array(32)),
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
  });

  it("places an encrypted buy order", async () => {
    const ob = await program.account.orderbook.fetch(orderbookPda);
    const orderCount  = ob.orderCount;
    const [orderPda] = PublicKey.findProgramAddressSync(
      [Buffer.from("order"), orderbookPda.toBuffer(), orderCount.toArrayLike(Buffer, "le", 8)],
      program.programId
    );
    const [escrowPda] = PublicKey.findProgramAddressSync(
      [Buffer.from("escrow"), orderbookPda.toBuffer(), orderCount.toArrayLike(Buffer, "le", 8)],
      program.programId
    );

    const ephemeralSecret = x25519.utils.randomSecretKey();
    const ephemeralPubkey = x25519.getPublicKey(ephemeralSecret);
    const sharedSecret    = x25519.getSharedSecret(ephemeralSecret, mxePubkeyBytes);
    const nonce           = BigInt(Date.now());

    const isBuy    = true;
    const price    = 200n;
    const size     = 1_000n;
    const ts       = BigInt(Math.floor(Date.now() / 1000));

    const isBuyEnc = encryptBool(isBuy, sharedSecret, nonce);
    const priceEnc = encryptU64(price,  sharedSecret, nonce + 1n);
    const sizeEnc  = encryptU64(size,   sharedSecret, nonce + 2n);
    const ownerEnc = encryptBytes32(buyer.publicKey.toBytes(), sharedSecret, nonce + 3n);

    const orderPlaintext = new BigUint64Array([isBuy ? 1n : 0n, price, size, ts]);
    const cipher         = new RescueCipher(sharedSecret);
    const orderCt        = cipher.encrypt([...orderPlaintext], nonce)[0];

    const compOffset     = randomComputationOffset();
    const compPda        = getComputationAccAddress(clusterOffset, compOffset);
    const mxeAccount     = getMXEAccAddress(program.programId);

    await program.methods
      .placeOrder(
        compOffset,
        Array.from(orderCt.slice(0, 96)),
        Array.from(ephemeralPubkey),
        new BN(nonce.toString()),
        new BN("10000"),
        Array.from(isBuyEnc),
        Array.from(priceEnc),
        Array.from(sizeEnc),
        Array.from(ownerEnc),
        new BN(1), new BN(1000000), new BN(1), new BN(1000000)
      )
      .accounts({
        orderbook:        orderbookPda,
        user:             buyer.publicKey,
        order:            orderPda,
        userToken:        buyerToken,
        escrowToken:      escrowPda,
        tokenProgram:     TOKEN_PROGRAM_ID,
        systemProgram:    SystemProgram.programId,
        rent:             SYSVAR_RENT_PUBKEY,
        signPdaAccount:   PublicKey.findProgramAddressSync([Buffer.from("sign_pda")], ARCIUM_PROGRAM_ID)[0],
        mxeAccount,
        mempoolAccount:   getMempoolAccAddress(clusterOffset),
        executingPool:    getExecutingPoolAccAddress(clusterOffset),
        computationAccount: compPda,
        compDefAccount:   getCompDefAccAddress(program.programId, COMP_DEF_VALIDATE_ORDER),
        clusterAccount:   getClusterAccAddress(clusterOffset),
        poolAccount:      PublicKey.findProgramAddressSync([Buffer.from("pool")], ARCIUM_PROGRAM_ID)[0],
        clockAccount:     PublicKey.findProgramAddressSync([Buffer.from("clock")], ARCIUM_PROGRAM_ID)[0],
        arciumProgram:    ARCIUM_PROGRAM_ID,
        escrowAuthority:  escrowAuthPda,
      } as any)
      .signers([buyer])
      .rpc();
  });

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
    const amountEnc    = encryptU64(amount, sharedSec, nonce);
    const protocolEnc  = encryptU64(0n,     sharedSec, nonce + 1n);
    const minApyEnc    = encryptU64(1000n,  sharedSec, nonce + 2n);
    const maxDdEnc     = encryptU64(500n,   sharedSec, nonce + 3n);
    const acEnc        = encryptU64(1n,     sharedSec, nonce + 4n);
    const ownerEnc     = encryptBytes32(user.publicKey.toBytes(), sharedSec, nonce + 5n);

    const cipher     = new RescueCipher(sharedSec);
    const posCt      = cipher.encrypt([amount, 0n, 1000n, 500n, 1n], nonce)[0];

    const compOffset = randomComputationOffset();
    const compPda    = getComputationAccAddress(clusterOffset, compOffset);

    await program.methods
      .openYieldPosition(
        compOffset,
        Array.from(posCt.slice(0, 96)),
        Array.from(x25519.getPublicKey(ephemeral)),
        new BN(nonce.toString()),
        new BN(amount.toString()),
        { raydium: {} } as any,
        true,
        Array.from(amountEnc),
        Array.from(protocolEnc),
        Array.from(minApyEnc),
        Array.from(maxDdEnc),
        Array.from(acEnc),
        Array.from(ownerEnc),
        new BN(3140), new BN(1870), new BN(920), new BN(4410)
      )
      .accounts({
        orderbook: orderbookPda,
        user: user.publicKey,
        position: positionPda,
        userToken,
        vaultToken: vaultPda,
        tokenProgram: TOKEN_PROGRAM_ID,
        systemProgram: SystemProgram.programId,
        rent:             SYSVAR_RENT_PUBKEY,
        signPdaAccount:   PublicKey.findProgramAddressSync([Buffer.from("sign_pda")], ARCIUM_PROGRAM_ID)[0],
        mxeAccount:       getMXEAccAddress(program.programId),
        mempoolAccount:   getMempoolAccAddress(clusterOffset),
        executingPool:    getExecutingPoolAccAddress(clusterOffset),
        computationAccount: compPda,
        compDefAccount:   getCompDefAccAddress(program.programId, COMP_DEF_ROUTE_YIELD),
        clusterAccount:   getClusterAccAddress(clusterOffset),
        poolAccount:      PublicKey.findProgramAddressSync([Buffer.from("pool")], ARCIUM_PROGRAM_ID)[0],
        clockAccount:     PublicKey.findProgramAddressSync([Buffer.from("clock")], ARCIUM_PROGRAM_ID)[0],
        arciumProgram:    ARCIUM_PROGRAM_ID,
        escrowAuthority:  escrowAuthPda,
      } as any)
      .signers([user])
      .rpc();
  });
});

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
      if (mxePublicKey) return mxePublicKey;
    } catch (error) {}
    await new Promise((resolve) => setTimeout(resolve, retryDelayMs));
  }
  throw new Error("Failed to fetch MXE public key");
}
