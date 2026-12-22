//! `xmatr-template` CLI: generate publisher keys, sign and verify manifests,
//! and list the catalog.

use std::collections::HashSet;
use std::process::ExitCode;

use xmatr_templates::{generate_keypair, TemplateCatalog, TemplateManifest, TemplateSigningKey};

fn usage() -> ! {
    eprintln!(
        "usage:\n  \
         xmatr-template generate-key [--out <der-file>]\n  \
         xmatr-template sign <manifest.json> --key <der-file>\n  \
         xmatr-template verify <manifest.json> [--trusted <hex-pubkey>...]\n  \
         xmatr-template list"
    );
    std::process::exit(2);
}

fn flag_value(args: &[String], name: &str) -> Option<String> {
    let mut i = 0;
    while i < args.len() {
        if args[i] == name {
            return args.get(i + 1).cloned();
        }
        i += 1;
    }
    None
}

fn flag_values(args: &[String], name: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if args[i] == name {
            if let Some(v) = args.get(i + 1) {
                out.push(v.clone());
                i += 2;
                continue;
            }
        }
        i += 1;
    }
    out
}

fn cmd_generate_key(args: &[String]) -> Result<(), String> {
    let (pub_hex, der) = generate_keypair().map_err(|e| e.to_string())?;
    if let Some(out) = flag_value(args, "--out") {
        std::fs::write(&out, &der).map_err(|e| format!("write key: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&out, std::fs::Permissions::from_mode(0o600))
                .map_err(|e| format!("chmod key: {e}"))?;
        }
        eprintln!("wrote private key (PKCS#8 DER) to {out}");
    } else {
        eprintln!("no --out given; private key DER NOT persisted (use --out to save it)");
    }
    println!("{pub_hex}");
    Ok(())
}

fn cmd_sign(args: &[String]) -> Result<(), String> {
    let path = args
        .first()
        .cloned()
        .ok_or("sign: manifest path required")?;
    let key_path = flag_value(args, "--key").ok_or("sign: --key <der-file> required")?;
    let der = std::fs::read(&key_path).map_err(|e| format!("read key: {e}"))?;
    let key = TemplateSigningKey::from_pkcs8_der(&der).map_err(|e| e.to_string())?;
    let src = std::fs::read_to_string(&path).map_err(|e| format!("read manifest: {e}"))?;
    let mut m = TemplateManifest::parse(&src).map_err(|e| e.to_string())?;
    m.sign(&key);
    std::fs::write(&path, m.to_json() + "\n").map_err(|e| format!("write manifest: {e}"))?;
    eprintln!("signed {} with publisher {}", path, key.public_hex());
    Ok(())
}

fn cmd_verify(args: &[String]) -> Result<bool, String> {
    let path = args
        .first()
        .cloned()
        .ok_or("verify: manifest path required")?;
    let trusted = flag_values(args, "--trusted");
    let src = std::fs::read_to_string(&path).map_err(|e| format!("read manifest: {e}"))?;
    let m = TemplateManifest::parse(&src).map_err(|e| e.to_string())?;
    if let Err(e) = m.verify_signature() {
        eprintln!("signature INVALID: {e}");
        return Ok(false);
    }
    if !trusted.is_empty() {
        let set: HashSet<String> = trusted.into_iter().collect();
        if !set.contains(m.publisher()) {
            eprintln!(
                "signature OK but publisher {} is not trusted",
                m.publisher()
            );
            return Ok(false);
        }
    }
    eprintln!("signature OK (publisher {})", m.publisher());
    Ok(true)
}

fn cmd_list() {
    let catalog = TemplateCatalog::from_env_or_default();
    for id in catalog.ids() {
        println!("{id}");
    }
    if catalog.ids().is_empty() {
        eprintln!("(no trusted templates: check XMATR_TEMPLATE_PUBLISHER_KEYS)");
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (cmd, rest): (&str, &[String]) = match args.split_first() {
        Some((c, r)) => (c, r),
        None => usage(),
    };
    let result = match cmd {
        "generate-key" => cmd_generate_key(rest).map(|_| true),
        "sign" => cmd_sign(rest).map(|_| true),
        "verify" => cmd_verify(rest),
        "list" => {
            cmd_list();
            return ExitCode::SUCCESS;
        }
        _ => usage(),
    };
    match result {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(1)
        }
    }
}
