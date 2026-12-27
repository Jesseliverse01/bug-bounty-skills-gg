use {
    anchor_lang::{
        prelude::Pubkey,
        solana_program::{instruction::Instruction, system_program},
        AccountDeserialize, InstructionData, ToAccountMetas,
    },
    litesvm::LiteSVM,
    solana_keypair::Keypair,
    solana_message::{Message, VersionedMessage},
    solana_signer::Signer,
    solana_transaction::versioned::VersionedTransaction,
};

const WITHDRAW_LAMPORTS: u64 = 500_000_000;
/// One signature on a legacy transaction.
const TX_FEE_LAMPORTS: u64 = 5_000;

fn send(
    svm: &mut LiteSVM,
    payer: &Keypair,
    instruction: Instruction,
    signers: &[&Keypair],
) -> Result<litesvm::types::TransactionMetadata, litesvm::types::FailedTransactionMetadata> {
    let blockhash = svm.latest_blockhash();
    let msg = Message::new_with_blockhash(&[instruction], Some(&payer.pubkey()), &blockhash);
    let tx = VersionedTransaction::try_new(VersionedMessage::Legacy(msg), signers).unwrap();
    svm.send_transaction(tx)
}

fn lamports(svm: &LiteSVM, pubkey: &Pubkey) -> u64 {
    svm.get_account(pubkey).unwrap().lamports
}

fn withdraw_instruction(
    authority: Pubkey,
    vault: Pubkey,
    recipient: Pubkey,
    amount: u64,
) -> Instruction {
    Instruction::new_with_bytes(
        vault_safe::id(),
        &vault_safe::instruction::Withdraw { amount }.data(),
        vault_safe::accounts::Withdraw {
            vault,
            authority,
            recipient,
        }
        .to_account_metas(None),
    )
}

/// Deploy the compiled program into LiteSVM, fund an authority, and
/// initialize the vault with 2 SOL plus its rent-exempt minimum.
/// Returns the SVM, the authority, and the vault PDA.
fn setup() -> (LiteSVM, Keypair, Pubkey) {
    let program_id = vault_safe::id();
    let authority = Keypair::new();
    let vault = Pubkey::find_program_address(&[vault_safe::VAULT_SEED], &program_id).0;

    let mut svm = LiteSVM::new();
    let bytes = include_bytes!(concat!(
        env!("CARGO_TARGET_TMPDIR"),
        "/../deploy/vault_safe.so"
    ));
    svm.add_program(program_id, bytes).unwrap();
    svm.airdrop(&authority.pubkey(), 5_000_000_000).unwrap();

    let instruction = Instruction::new_with_bytes(
        program_id,
        &vault_safe::instruction::Initialize {}.data(),
        vault_safe::accounts::Initialize {
            authority: authority.pubkey(),
            vault,
            system_program: system_program::ID,
        }
        .to_account_metas(None),
    );
    let res = send(&mut svm, &authority, instruction, &[&authority]);
    assert!(res.is_ok(), "initialize failed: {:?}", res.err());

    let vault_account = svm.get_account(&vault).unwrap();
    let mut data: &[u8] = &vault_account.data;
    let state = vault_safe::Vault::try_deserialize(&mut data).unwrap();
    assert_eq!(state.authority, authority.pubkey());
    assert!(
        vault_account.lamports > vault_safe::VAULT_FUNDING_LAMPORTS,
        "vault should hold the funding plus rent, got {}",
        vault_account.lamports
    );
    println!(
        "vault initialized: authority={} vault_lamports={}",
        authority.pubkey(),
        vault_account.lamports
    );

    (svm, authority, vault)
}

#[test]
fn stranger_is_rejected_even_signing_for_themselves() {
    let (mut svm, _authority, vault) = setup();

    // The stranger signs, so the Signer check passes. What stops
    // them is has_one: the key they signed with is not the
    // authority stored in the vault.
    let stranger = Keypair::new();
    svm.airdrop(&stranger.pubkey(), 1_000_000_000).unwrap();
    let vault_before = lamports(&svm, &vault);

    let instruction = withdraw_instruction(
        stranger.pubkey(),
        vault,
        stranger.pubkey(),
        1_500_000_000,
    );
    let res = send(&mut svm, &stranger, instruction, &[&stranger]);
    let failed = res.expect_err("stranger withdraw must fail on the safe program");
    println!("stranger withdraw rejected: {:?}", failed.err);
    for log in &failed.meta.logs {
        println!("  log: {}", log);
    }

    assert_eq!(lamports(&svm, &vault), vault_before);
    println!("vault unchanged at {} lamports", vault_before);
}

#[test]
fn authority_can_still_withdraw() {
    let (mut svm, authority, vault) = setup();
    let vault_before = lamports(&svm, &vault);
    let authority_before = lamports(&svm, &authority.pubkey());

    let instruction = withdraw_instruction(
        authority.pubkey(),
        vault,
        authority.pubkey(),
        WITHDRAW_LAMPORTS,
    );
    let res = send(&mut svm, &authority, instruction, &[&authority]);
    assert!(
        res.is_ok(),
        "authority withdraw should succeed: {:?}",
        res.err()
    );

    let vault_after = lamports(&svm, &vault);
    let authority_after = lamports(&svm, &authority.pubkey());
    println!(
        "authority withdrew {} lamports: vault {} -> {}, authority {} -> {}",
        WITHDRAW_LAMPORTS, vault_before, vault_after, authority_before, authority_after
    );
    assert_eq!(vault_after, vault_before - WITHDRAW_LAMPORTS);
    assert_eq!(
        authority_after,
        authority_before + WITHDRAW_LAMPORTS - TX_FEE_LAMPORTS
    );
}
