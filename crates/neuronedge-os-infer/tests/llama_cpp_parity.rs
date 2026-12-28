//! Compare independently generated ASCII pieces with the installed CPU CLI.
#![cfg(feature = "std")]
mod common;
use common::*;
use neuronedge_os_infer::*;
use std::{path::PathBuf, process::Command, sync::Arc};
// Pinned reference: llama.cpp v1.2.0 build 13368. LLAMA_CPP_BIN names
// llama-completion. Use llama-tokenize from the same installation.
type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
fn reference(tokenize: bool) -> TestResult<Option<PathBuf>> {
    let required =
        std::env::var_os("NEURONEDGE_OS_REQUIRE_PARITY").as_deref() == Some("1".as_ref());
    let configured = std::env::var_os("LLAMA_CPP_BIN").map(PathBuf::from);
    let paths = std::env::var_os("PATH").unwrap_or_default();
    let find = |name: &std::path::Path| {
        std::env::split_paths(&paths)
            .chain([PathBuf::from("/opt/homebrew/bin")])
            .map(|p| p.join(name))
            .find(|p| p.is_file())
    };
    let name = configured.unwrap_or_else(|| "llama-completion".into());
    let bin = if name.components().count() == 1 {
        find(&name)
    } else {
        Some(name.clone()).filter(|p| p.is_file())
    };
    let bin = bin.map(|p| {
        if tokenize {
            p.with_file_name("llama-tokenize")
        } else {
            p
        }
    });
    let Some(bin) = bin.filter(|p| p.is_file()) else {
        let msg = format!(
            "missing llama.cpp {} for LLAMA_CPP_BIN={} (NEURONEDGE_OS_REQUIRE_PARITY={required})",
            if tokenize {
                "llama-tokenize"
            } else {
                "llama-completion"
            },
            name.display()
        );
        if required {
            return Err(msg.into());
        }
        eprintln!("skipped: {msg}");
        return Ok(None);
    };
    let result = Command::new(&bin).arg("--version").output()?;
    let version = String::from_utf8([result.stdout, result.stderr].concat())?;
    eprintln!("{} {}", bin.display(), version.trim());
    assert!(result.status.success() && !version.trim().is_empty());
    assert!(
        version.contains("version: 1.2.0 (build 13368,"),
        "unexpected llama.cpp reference: {version}"
    );
    Ok(Some(bin))
}
#[test]
fn cpu_greedy() -> TestResult {
    let Some(bin) = reference(false)? else {
        return Ok(());
    };
    let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR"))?;
    for kind in [GgmlType::F32, GgmlType::F16, GgmlType::Q8_0, GgmlType::Q4_0] {
        for seed in [42, 43] {
            let path = dir.path().join("tiny.gguf");
            let bytes = writer::tiny_llama(kind, seed);
            std::fs::write(&path, &bytes)?;
            let model = LlamaModel::load(Arc::new(SealedWeights::from_owned_bytes(
                bytes, &Hash, None,
            )?))?;
            for prompt in ["Hello", "Hi"] {
                let ids = model.tokenizer().encode(prompt, true)?;
                let (t, s) = owner()?;
                let mut kv = model.new_session(t.clone(), s.clone(), 1 << 20)?;
                let (tokens, _) = model.generate_greedy(&t, &s, &ids, 8, &mut kv)?;
                let expected = model.tokenizer().decode(&tokens, false)?;
                let report = bench::run_cpu_benchmark(&model, t, s, &ids, 32)?;
                eprintln!(
            "{} {kind:?} seed={seed} prompt={prompt:?} {} TTFT {:.3} ms, {:.2} tokens/s, {tokens:?} {expected:?}",
            bin.display(),
            report.backend,
            report.ttft_ms,
            report.decode_tok_per_sec
        );
                let mut cmd = Command::new(&bin);
                cmd.arg("-m").arg(&path).arg("--seed").arg(seed.to_string());
                cmd.args([
                    "-ngl",
                    "0",
                    "--device",
                    "none",
                    "--no-op-offload",
                    "--cache-type-k",
                    "f32",
                    "--cache-type-v",
                    "f32",
                    "--flash-attn",
                    "off",
                    "--fit",
                    "off",
                    "--temp",
                    "0",
                    "-n",
                    "8",
                    "-p",
                    prompt,
                    "--no-display-prompt",
                    "--no-conversation",
                    "--no-warmup",
                    "--color",
                    "off",
                ]);
                let result = cmd.output()?;
                let stdout = String::from_utf8(result.stdout)?;
                eprintln!("stdout {stdout:?}");
                assert!(
                    result.status.success(),
                    "{}",
                    String::from_utf8_lossy(&result.stderr)
                );
                let actual = stdout.trim_end_matches('\n');
                assert_eq!(actual, expected);
                // Each printable piece has a unique ID in this vocabulary.
                assert_eq!(tokens.len(), 8);
                assert_eq!(actual.len(), tokens.len());
                assert_eq!(
                    actual
                        .bytes()
                        .map(|b| u32::from(b) - 29)
                        .collect::<Vec<_>>(),
                    tokens
                );
            }
        }
    }
    Ok(())
}
#[test]
fn scored_pieces() -> TestResult {
    let Some(bin) = reference(true)? else {
        return Ok(());
    };
    let mut bytes = writer::tiny_llama(GgmlType::Q4_0, 42);
    // Keep the same byte count and tensor offsets while introducing competing merges.
    let pieces = |tokens: [&str; 7]| {
        let mut b = Vec::new();
        for t in tokens {
            b.extend((t.len() as u64).to_le_bytes());
            b.extend(t.as_bytes());
        }
        b
    };
    let old = pieces(["<unk>", "<s>", "</s>", "▁", "!", "\"", "#"]);
    let new = pieces(["!", "<s>", "</s>", "▁", "el", "He", "ell"]);
    let i = bytes
        .windows(old.len())
        .position(|s| s == old)
        .ok_or("missing vocabulary")?;
    bytes[i..i + old.len()].copy_from_slice(&new);
    let tokenizer = Tokenizer::from_gguf(&GgufFile::parse(&bytes)?)?;
    let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR"))?;
    let path = dir.path().join("pieces.gguf");
    std::fs::write(&path, bytes)?;
    let result = Command::new(bin)
        .arg("-m")
        .arg(path)
        .args(["-p", "Hello", "--ids"])
        .output()?;
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let ids = String::from_utf8(result.stdout)?;
    eprintln!("llama-tokenize {ids}");
    assert_eq!(
        ids.trim(),
        format!("{:?}", tokenizer.encode("Hello", true)?)
    );
    Ok(())
}
