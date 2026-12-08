#![forbid(unsafe_code)]
#[cfg(not(unix))]
fn main() {
    eprintln!("SGG4 file CLI requires POSIX");
    std::process::exit(1);
}
#[cfg(unix)]
mod cli {
    use clap::{Parser, Subcommand, ValueEnum};
    use softgreengrass::{
        container::*, hybrid, multiverse, signatures, threshold, version_guard, Suite,
    };
    use std::{io, path::PathBuf};
    #[derive(Clone, Copy, ValueEnum)]
    enum Profile {
        #[value(name = "core-siv")]
        CoreSiv,
        #[value(name = "core-stream")]
        CoreStream,
        #[value(name = "fortress-2")]
        Fortress2,
        #[value(name = "fortress-3")]
        Fortress3,
        #[value(name = "fortress-c")]
        FortressC,
        #[value(name = "fortress-siv")]
        FortressSiv,
        #[value(name = "fortress-c-siv")]
        FortressCSiv,
        #[value(name = "absolute-255")]
        Absolute255,
        #[value(name = "absolute-521")]
        Absolute521,
    }
    impl From<Profile> for Suite {
        fn from(p: Profile) -> Self {
            match p {
                Profile::CoreSiv => Self::CoreSiv,
                Profile::CoreStream => Self::CoreStream,
                Profile::Fortress2 => Self::Fortress2,
                Profile::Fortress3 => Self::Fortress3,
                Profile::FortressC => Self::FortressC,
                Profile::FortressSiv => Self::FortressSiv,
                Profile::FortressCSiv => Self::FortressCSiv,
                Profile::Absolute255 => Self::Absolute255,
                Profile::Absolute521 => Self::Absolute521,
            }
        }
    }
    #[derive(Parser)]
    #[command(
        name = "sgg4",
        version,
        about = "SGG4 experimental research core; not audited"
    )]
    struct Args {
        #[command(subcommand)]
        command: Command,
    }
    #[derive(Subcommand)]
    enum Command {
        Seal {
            source: PathBuf,
            output: PathBuf,
            #[arg(long)]
            key: PathBuf,
            #[arg(long, value_enum)]
            suite: Profile,
            #[arg(long, default_value_t = 65536)]
            block: usize,
            #[arg(long)]
            blocks: Option<u64>,
        },
        PrepareAbsolute {
            #[arg(long)]
            key: PathBuf,
            #[arg(long, value_enum)]
            suite: Profile,
            #[arg(long, default_value_t = 65536)]
            block: usize,
            #[arg(long)]
            blocks: u64,
            #[arg(
                long,
                conflicts_with = "os_random_demo",
                required_unless_present = "os_random_demo"
            )]
            entropy_file: Option<PathBuf>,
            #[arg(long)]
            os_random_demo: bool,
        },
        SealPrepared {
            source: PathBuf,
            output: PathBuf,
            #[arg(long)]
            key: PathBuf,
            #[arg(long)]
            registry: PathBuf,
        },
        Open {
            source: PathBuf,
            output: PathBuf,
            #[arg(long)]
            key: PathBuf,
            #[arg(long, value_enum)]
            suite: Option<Profile>,
        },
        Verify {
            source: PathBuf,
            #[arg(long)]
            key: PathBuf,
            #[arg(long, value_enum)]
            suite: Option<Profile>,
        },
        Inspect {
            source: PathBuf,
        },
        MvSeal {
            output: PathBuf,
            #[arg(long = "source")]
            sources: Vec<PathBuf>,
            #[arg(long = "key")]
            keys: Vec<PathBuf>,
            #[arg(long, default_value = "")]
            context: String,
            #[arg(long)]
            slots: u16,
            #[arg(long, default_value_t = 65536)]
            block: usize,
            #[arg(long)]
            blocks: u64,
        },
        MvOpen {
            source: PathBuf,
            output: PathBuf,
            #[arg(long)]
            key: PathBuf,
            #[arg(long, default_value = "")]
            context: String,
        },
        MvVerify {
            source: PathBuf,
            #[arg(long)]
            key: PathBuf,
            #[arg(long, default_value = "")]
            context: String,
        },
        MvInspect {
            source: PathBuf,
        },
        PqKeygen {
            #[arg(long)]
            secret: PathBuf,
            #[arg(long)]
            public: PathBuf,
        },
        PqWrap {
            #[arg(long)]
            key: PathBuf,
            #[arg(long)]
            public: PathBuf,
            #[arg(long)]
            output: PathBuf,
            #[arg(long)]
            trusted_recipient: bool,
        },
        PqUnwrap {
            #[arg(long)]
            packet: PathBuf,
            #[arg(long)]
            secret: PathBuf,
            #[arg(long)]
            key: PathBuf,
        },
        SigKeygen {
            #[arg(long)]
            secret: PathBuf,
            #[arg(long)]
            public: PathBuf,
        },
        SigSign {
            object: PathBuf,
            #[arg(long)]
            packet: PathBuf,
            #[arg(long)]
            secret: PathBuf,
            #[arg(long)]
            signature: PathBuf,
        },
        SigVerify {
            object: PathBuf,
            #[arg(long)]
            packet: PathBuf,
            #[arg(long)]
            signature: PathBuf,
            #[arg(long)]
            sender_public: PathBuf,
            #[arg(long)]
            trusted_sender: bool,
        },
        PqOpenSigned {
            object: PathBuf,
            output: PathBuf,
            #[arg(long)]
            packet: PathBuf,
            #[arg(long)]
            signature: PathBuf,
            #[arg(long)]
            sender_public: PathBuf,
            #[arg(long)]
            trusted_sender: bool,
            #[arg(long)]
            secret: PathBuf,
        },
        PqUnwrapSigned {
            object: PathBuf,
            #[arg(long)]
            packet: PathBuf,
            #[arg(long)]
            signature: PathBuf,
            #[arg(long)]
            sender_public: PathBuf,
            #[arg(long)]
            trusted_sender: bool,
            #[arg(long)]
            secret: PathBuf,
            #[arg(long)]
            key: PathBuf,
        },
        SplitAbsolute {
            #[arg(long)]
            key: PathBuf,
            #[arg(long)]
            threshold: u8,
            #[arg(long = "share", required = true)]
            shares: Vec<PathBuf>,
            #[arg(
                long,
                conflicts_with = "os_random_demo",
                required_unless_present = "os_random_demo"
            )]
            entropy_file: Option<PathBuf>,
            #[arg(long)]
            os_random_demo: bool,
        },
        VgInit {
            #[arg(long)]
            state: PathBuf,
            #[arg(long)]
            public: PathBuf,
            #[arg(long)]
            series: String,
            #[arg(long)]
            trusted_anchor: bool,
        },
        VgSign {
            object: PathBuf,
            #[arg(long)]
            secret: PathBuf,
            #[arg(long)]
            series: String,
            #[arg(long)]
            previous: Option<PathBuf>,
            #[arg(long)]
            manifest: PathBuf,
        },
        VgAccept {
            object: PathBuf,
            #[arg(long)]
            state: PathBuf,
            #[arg(long)]
            manifest: PathBuf,
        },
        VgStatus {
            #[arg(long)]
            state: PathBuf,
        },
        VgOpen {
            object: PathBuf,
            output: PathBuf,
            #[arg(long)]
            state: PathBuf,
            #[arg(long)]
            key: PathBuf,
        },
        AuthShares {
            #[arg(long = "share", required = true)]
            shares: Vec<PathBuf>,
            #[arg(long)]
            tags: PathBuf,
            #[arg(long)]
            verifier: PathBuf,
            #[arg(long)]
            trusted_dealer: bool,
            #[arg(
                long,
                conflicts_with = "os_random_demo",
                required_unless_present = "os_random_demo"
            )]
            entropy_file: Option<PathBuf>,
            #[arg(long)]
            os_random_demo: bool,
        },
        RecoverAuthenticated {
            #[arg(long = "share", required = true)]
            shares: Vec<PathBuf>,
            #[arg(long)]
            tags: PathBuf,
            #[arg(long)]
            verifier: PathBuf,
            #[arg(long)]
            registry: PathBuf,
            #[arg(long)]
            key: PathBuf,
        },
        RecoverAbsolute {
            #[arg(long)]
            key: PathBuf,
            #[arg(long = "share", required = true)]
            shares: Vec<PathBuf>,
            #[arg(long)]
            trusted_shares: bool,
        },
    }
    fn series_id(s: &str) -> io::Result<[u8; 32]> {
        if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(io::Error::other("Expected 64 hexadecimal digits"));
        }
        let mut id = [0; 32];
        for (i, b) in id.iter_mut().enumerate() {
            *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16)
                .map_err(|_| io::Error::other("Invalid series identifier"))?;
        }
        Ok(id)
    }
    fn run() -> io::Result<()> {
        match Args::parse().command {
            Command::Seal {
                source,
                output,
                key,
                suite,
                block,
                blocks,
            } => {
                seal_file(&source, &output, &key, suite.into(), block, blocks)?;
            }
            Command::PrepareAbsolute {
                key,
                suite,
                block,
                blocks,
                entropy_file,
                os_random_demo,
            } => {
                if os_random_demo {
                    eprintln!("Warning: OS CSPRNG does not establish perfect secrecy.");
                }
                prepare_absolute(&key, suite.into(), block, blocks, entropy_file.as_deref())?;
            }
            Command::SealPrepared {
                source,
                output,
                key,
                registry,
            } => {
                seal_prepared(&source, &output, &key, &registry)?;
            }
            Command::Open {
                source,
                output,
                key,
                suite,
            } => {
                open_file(&source, &output, &key, suite.map(Into::into))?;
            }
            Command::Verify { source, key, suite } => {
                verify_file(&source, &key, suite.map(Into::into))?;
            }
            Command::SplitAbsolute {
                key,
                threshold,
                shares,
                entropy_file,
                os_random_demo,
            } => {
                if os_random_demo {
                    eprintln!("Warning: OS CSPRNG sharing is computational only.");
                }
                threshold::split(&key, &shares, threshold, entropy_file.as_deref())?;
            }
            Command::VgInit {
                state,
                public,
                series,
                trusted_anchor,
            } => {
                if !trusted_anchor {
                    return Err(io::Error::other(
                        "Authenticate the authority and series first",
                    ));
                }
                version_guard::init(&state, &public, series_id(&series)?)?;
            }
            Command::VgSign {
                object,
                secret,
                series,
                previous,
                manifest,
            } => {
                version_guard::sign(
                    &object,
                    &secret,
                    series_id(&series)?,
                    previous.as_deref(),
                    &manifest,
                )?;
            }
            Command::VgAccept {
                object,
                state,
                manifest,
            } => {
                version_guard::accept(&state, &object, &manifest)?;
            }
            Command::VgStatus { state } => {
                println!("revision={}", version_guard::current(&state)?);
                return Ok(());
            }
            Command::VgOpen {
                object,
                output,
                state,
                key,
            } => {
                version_guard::open(&state, &object, &key, &output)?;
            }
            Command::AuthShares {
                shares,
                tags,
                verifier,
                trusted_dealer,
                entropy_file,
                os_random_demo,
            } => {
                if !trusted_dealer {
                    return Err(io::Error::other("Trusted dealer required"));
                }
                if os_random_demo {
                    eprintln!("Warning: OS CSPRNG authentication is computational only.");
                }
                threshold::auth::issue(&shares, &tags, &verifier, entropy_file.as_deref())?;
            }
            Command::RecoverAuthenticated {
                shares,
                tags,
                verifier,
                registry,
                key,
            } => {
                threshold::auth::recover(&shares, &tags, &verifier, &registry, &key)?;
            }
            Command::RecoverAbsolute {
                key,
                shares,
                trusted_shares,
            } => {
                if !trusted_shares {
                    return Err(io::Error::other(
                        "Recovery requires trusted, authenticated shares",
                    ));
                }
                let set = threshold::recover_trusted(&shares, &key)?;
                if set.demo() {
                    eprintln!("Warning: shares were marked as computational demo.");
                }
            }
            Command::SigKeygen { secret, public } => signatures::keygen(&secret, &public)?,
            Command::SigSign {
                object,
                packet,
                secret,
                signature,
            } => signatures::sign(&object, &packet, &secret, &signature)?,
            Command::SigVerify {
                object,
                packet,
                signature,
                sender_public,
                trusted_sender,
            } => {
                if !trusted_sender {
                    return Err(io::Error::other("Authenticate sender public key first"));
                }
                signatures::verify(&object, &packet, &signature, &sender_public)?;
            }
            Command::PqOpenSigned {
                object,
                output,
                packet,
                signature,
                sender_public,
                trusted_sender,
                secret,
            } => {
                if !trusted_sender {
                    return Err(io::Error::other("Authenticate sender public key first"));
                }
                signatures::open_signed(
                    &object,
                    &packet,
                    &signature,
                    &sender_public,
                    &secret,
                    &output,
                )?;
            }
            Command::PqUnwrapSigned {
                object,
                packet,
                signature,
                sender_public,
                trusted_sender,
                secret,
                key,
            } => {
                if !trusted_sender {
                    return Err(io::Error::other("Authenticate sender public key first"));
                }
                signatures::unwrap_signed(
                    &object,
                    &packet,
                    &signature,
                    &sender_public,
                    &secret,
                    &key,
                )?;
            }
            Command::PqKeygen { secret, public } => hybrid::keygen(&secret, &public)?,
            Command::PqWrap {
                key,
                public,
                output,
                trusted_recipient,
            } => {
                if !trusted_recipient {
                    return Err(io::Error::other(
                        "Authenticate the recipient public key first",
                    ));
                }
                hybrid::wrap_file(&key, &public, &output)?;
            }
            Command::PqUnwrap {
                packet,
                secret,
                key,
            } => hybrid::unwrap_file(&packet, &secret, &key)?,
            Command::MvSeal {
                output,
                sources,
                keys,
                context,
                slots,
                block,
                blocks,
            } => {
                multiverse::seal(&sources, &keys, &output, &context, slots, block, blocks)?;
            }
            Command::MvOpen {
                source,
                output,
                key,
                context,
            } => multiverse::open(&source, &key, &output, &context)?,
            Command::MvVerify {
                source,
                key,
                context,
            } => multiverse::verify(&source, &key, &context)?,
            Command::MvInspect { source } => {
                let h = multiverse::inspect(&source)?;
                println!(
                    "format=SGG3-PQ-1 slots={} block={} blocks={} bytes={} authenticated=false",
                    h.slots(),
                    h.block(),
                    h.blocks(),
                    h.object_bytes()
                );
                return Ok(());
            }
            Command::Inspect { source } => {
                let h = inspect_file(&source)?;
                println!(
                    "suite={:?} block={} blocks={} bytes={} authenticated=false",
                    h.suite(),
                    h.block(),
                    h.blocks(),
                    h.object_bytes()
                );
                return Ok(());
            }
        }
        println!("OK");
        Ok(())
    }
    pub fn main() {
        if run().is_err() {
            eprintln!(
                "SGG4: operation failed; check inputs, permissions, capacity, and key lifecycle."
            );
            std::process::exit(1)
        }
    }
}
#[cfg(unix)]
fn main() {
    cli::main();
}
