fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    println!("cargo::rerun-if-changed=./certgen");
    println!("cargo::rerun-if-changed=./jcardsim/pom.xml");

    let out_path =
        std::path::PathBuf::from(std::env::var("OUT_DIR").expect("No output directory given"));

    unsafe {
        std::env::set_var("CARGO_TARGET_DIR", out_path.clone());
    }
    #[cfg(not(coverage))]
    {
        // Build WASM.
        //
        // A wasm-pack run that fails must stop the build here. Otherwise whatever
        // `.wasm` the previous run left in content/js is packaged up and served,
        // which is worse than a build that visibly breaks. A machine without
        // wasm-pack installed still gets a warning rather than a hard failure,
        // mirroring the npm probe below.
        //
        // The host rustflags have to be stripped from the nested cargo that
        // wasm-pack spawns: cargo exports them to build scripts, and an inherited
        // `RUSTFLAGS` (for instance the tss rpath a local .cargo/config.toml sets
        // for the *host* target) would otherwise be handed to rust-lld for the
        // wasm32 link, which rejects them outright. The generated web content must
        // not depend on how the host binary happens to be linked either.
        let wasm_build = std::process::Command::new("wasm-pack")
            .env_remove("RUSTFLAGS")
            .env_remove("CARGO_ENCODED_RUSTFLAGS")
            .arg("build")
            .arg("--release")
            .arg("--target")
            .arg("no-modules")
            .current_dir("./certgen")
            .output();
        match wasm_build {
            Ok(wasm_build) => {
                if !wasm_build.status.success() {
                    println!(
                        "WASM build failed {}",
                        String::from_utf8_lossy(&wasm_build.stdout)
                    );
                    eprintln!(
                        "WASM build failed {}",
                        String::from_utf8_lossy(&wasm_build.stderr)
                    );
                    panic!("wasm-pack build failed");
                }
            }
            Err(e) => {
                println!(
                    "cargo::warning=wasm-pack could not be run ({e}); the generated web content will not be refreshed"
                );
            }
        }
    }

    // false - run npm out of the source directory
    // true - run npm out of the build directory
    let use_out = false;

    let source_path =
        std::path::PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").expect("No source directory"));

    let content_dest_path = source_path.join("content").join("js");

    let p = if use_out {
        let p = out_path.join("js");
        std::fs::create_dir_all(&p).expect("Failed to create file for npm work files");

        for f in ["package.json", "package-lock.json"] {
            let src = source_path.join(f);
            let dest = p.join(f);
            std::fs::copy(src, dest)
                .unwrap_or_else(|_| panic!("Failed to copy input file {} for npm", f));
        }
        p
    } else {
        source_path.join("js")
    };

    println!(
        "current dir is {}",
        std::env::current_dir().unwrap().display()
    );

    if !use_out {
        std::fs::create_dir_all(&content_dest_path)
            .expect("Failed to create file for npm built files");
    }

    let npm_test = std::process::Command::new("npm")
        .current_dir(&p)
        .arg("--version")
        .status();

    println!("Npm path is {}", p.display());
    println!("cargo::rerun-if-changed=js");

    if npm_test.is_ok() {
        // `npm ci` installs exactly what package-lock.json pins instead of
        // re-resolving, so a build cannot pick up an unpinned dependency change.
        let npm_output = std::process::Command::new("npm")
            .current_dir(&p)
            .arg("ci")
            .status()
            .expect("Failed to run npm");
        if !npm_output.success() {
            panic!("Npm ci failed");
        }

        let nfp = p.join("node_modules");
        let filenames = vec![
            ("certgen-wasm/certgen_bg.wasm", "certgen_bg.wasm"),
            ("certgen-wasm/certgen.d.ts", "certgen_wasm.d.ts"),
            ("certgen-wasm/certgen.js", "certgen.js"),
        ];
        if use_out {
            for (f, g) in filenames {
                let src = nfp.join(f);
                std::fs::copy(src, out_path.join(g))
                    .unwrap_or_else(|_| panic!("Failed to copy js file {}", f));
            }
        } else {
            for (f, g) in filenames {
                let src = nfp.join(f);
                let dst = content_dest_path.join(g);
                std::fs::copy(&src, dst)
                    .unwrap_or_else(|_| panic!("Failed to copy js file {}", src.to_str().unwrap()));
            }
        }
    }
}
