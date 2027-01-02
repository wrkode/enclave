//! The `enclave` command line: argument parsing and output around the library.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use clap::{Args, Parser, Subcommand, ValueEnum};

use enclave::chart::{add_chart, ChartOptions};
use enclave::copy::{copy, CopyOptions};
use enclave::credentials::Credentials;
use enclave::file::{add_file, FileOptions};
use enclave::image::{add_image, ImageOptions};
use enclave::manifest::{sync, ContentManifest};
use enclave::oci::Platform;
use enclave::reference::Reference;
use enclave::registry_client::{RegistryClient, DEFAULT_PARALLEL_DOWNLOADS};
use enclave::report::{Reporter, Stderr};
use enclave::store::{Kind, ReadLock, Store, WriteLock};
use enclave::verify::Policy;
use enclave::{archive, extract, serve, unpack, Error, Result};

/// Package images, charts and files for sites without a network, and serve them there.
#[derive(Parser)]
#[command(name = "enclave", version, about)]
struct Cli {
    /// Directory of the content store
    #[arg(long, global = true, env = "ENCLAVE_STORE", default_value = "./store")]
    store: PathBuf,

    /// How many blobs to download, and how many items of a sync to add, at once
    #[arg(
        long,
        global = true,
        env = "ENCLAVE_JOBS",
        default_value_t = DEFAULT_PARALLEL_DOWNLOADS as u64,
        value_parser = clap::value_parser!(u64).range(1..=64)
    )]
    jobs: u64,

    /// Verification policy that images must satisfy to be added, synced or loaded, and that
    /// `verify` checks the stored images against
    #[arg(long, global = true, env = "ENCLAVE_POLICY", value_name = "FILE")]
    policy: Option<PathBuf>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Add an image, a chart or a file to the store
    #[command(subcommand)]
    Add(AddCommand),
    /// Add everything listed in a content manifest
    Sync {
        /// Path of the manifest
        #[arg(short = 'f', long = "file")]
        file: PathBuf,
        /// Then remove what the manifest doesn't list; skipped when anything failed to sync
        #[arg(long)]
        prune: bool,
        #[command(flatten)]
        helm: HelmArgs,
    },
    /// List what the store holds
    List {
        #[arg(short, long, value_enum, default_value_t = Output::Table)]
        output: Output,
    },
    /// Remove an item and delete the blobs nothing else uses
    Remove { name: String },
    /// Re-hash every blob and check every reference; with --policy, check signatures too
    Verify,
    /// Write the whole store to one archive
    Save {
        /// Archive to write, for example site.tar.zst
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Merge an archive into the store
    Load { archive: PathBuf },
    /// Serve the store over HTTP or HTTPS, read-only
    #[command(subcommand)]
    Serve(ServeCommand),
    /// Write a stored file or chart to a directory, or unpack an image's filesystem into one
    Extract {
        name: String,
        /// Directory to write into; for an image, an empty or new directory
        #[arg(short, long)]
        output: PathBuf,
        /// For an image stored for several platforms, the one to unpack (os/arch[/variant])
        #[arg(long, value_name = "OS/ARCH")]
        platform: Option<String>,
    },
    /// Push everything in the store to another registry
    Copy {
        /// Destination as host[:port][/prefix]
        #[arg(long)]
        to: String,
        /// Reach the destination without TLS
        #[arg(long)]
        plain_http: bool,
    },
}

#[derive(Subcommand)]
enum AddCommand {
    /// Pull an image from a registry
    Image {
        /// For example registry.k8s.io/pause:3.10
        reference: String,
        #[command(flatten)]
        fetch: ImageArgs,
    },
    /// Fetch a Helm chart from a classic repository or a registry
    Chart {
        name: String,
        /// Repository URL: https://... or oci://host/path
        #[arg(long)]
        repo: String,
        /// Chart version; the latest stable release when omitted
        #[arg(long)]
        version: Option<String>,
        /// Also add the images the chart deploys
        #[arg(long)]
        add_images: bool,
        #[command(flatten)]
        fetch: ImageArgs,
        #[command(flatten)]
        helm: HelmArgs,
    },
    /// Store a local file or a download
    File {
        /// A path or an http(s) URL
        source: String,
        /// Name to store it under; the last path segment when omitted
        #[arg(long)]
        name: Option<String>,
        /// Allow a URL without TLS
        #[arg(long)]
        plain_http: bool,
    },
}

#[derive(Args)]
struct ImageArgs {
    /// Keep only this platform (os/arch[/variant]); repeat for several
    #[arg(long = "platform", value_name = "OS/ARCH")]
    platforms: Vec<String>,
    /// Do not look for signatures or other referrers
    #[arg(long)]
    no_signatures: bool,
    /// Reach the registry or repository without TLS
    #[arg(long)]
    plain_http: bool,
}

impl ImageArgs {
    fn options(&self, policy: Option<Arc<Policy>>) -> Result<ImageOptions> {
        Ok(ImageOptions {
            platforms: self
                .platforms
                .iter()
                .map(|p| Platform::parse(p))
                .collect::<Result<_>>()?,
            signatures: !self.no_signatures,
            plain_http: self.plain_http,
            skip_if_present: false,
            policy,
        })
    }
}

#[derive(Args)]
struct HelmArgs {
    /// Program run as `helm template` to find a chart's images
    #[arg(
        long = "helm",
        env = "ENCLAVE_HELM",
        default_value = "helm",
        hide = true
    )]
    helm: PathBuf,
}

#[derive(Subcommand)]
enum ServeCommand {
    /// A read-only OCI registry
    Registry {
        #[arg(long, default_value = "0.0.0.0:5000")]
        listen: SocketAddr,
        /// Write a line per request to standard error
        #[arg(long)]
        log_requests: bool,
        #[command(flatten)]
        tls: TlsArgs,
    },
    /// Files by name and charts as <name>-<version>.tgz
    Files {
        #[arg(long, default_value = "0.0.0.0:8080")]
        listen: SocketAddr,
        /// Write a line per request to standard error
        #[arg(long)]
        log_requests: bool,
        #[command(flatten)]
        tls: TlsArgs,
    },
}

#[derive(Args)]
struct TlsArgs {
    /// Serve HTTPS with this PEM certificate chain, read again every minute
    #[arg(long, requires = "tls_key", env = "ENCLAVE_TLS_CERT")]
    tls_cert: Option<PathBuf>,
    /// The PEM private key of --tls-cert
    #[arg(long, requires = "tls_cert", env = "ENCLAVE_TLS_KEY")]
    tls_key: Option<PathBuf>,
    /// Let in only clients with a certificate issued by one of these PEM CA certificates
    #[arg(long, requires = "tls_cert", env = "ENCLAVE_CLIENT_CA")]
    client_ca: Option<PathBuf>,
    /// PEM certificate revocation lists for the client certificates
    #[arg(long, requires = "client_ca", env = "ENCLAVE_CLIENT_CRL")]
    client_crl: Option<PathBuf>,
}

impl TlsArgs {
    fn files(self) -> Option<serve::TlsFiles> {
        Some(serve::TlsFiles {
            cert: self.tls_cert?,
            key: self.tls_key?,
            client_ca: self.client_ca,
            client_crl: self.client_crl,
        })
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum Output {
    Table,
    Json,
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

// An unreadable Docker configuration should not stop anonymous pulls, so it only warns.
fn client(jobs: u64) -> Result<RegistryClient> {
    let credentials = Credentials::from_default_location().unwrap_or_else(|e| {
        Stderr.warn(&format!("{e}; continuing without credentials"));
        Credentials::anonymous()
    });
    for helper in credentials.missing_helpers() {
        Stderr.warn(&format!(
            "the Docker configuration names the credential helper {helper:?}, but \
             docker-credential-{helper} is not installed; registries it answers for use their \
             auths entry or no credentials"
        ));
    }
    Ok(RegistryClient::new(credentials)?.with_parallel_downloads(jobs as usize))
}

async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|e| Error::Other(format!("the operation was interrupted: {e}")))?
}

// Opens the store for a command that changes it, holding the store's write lock until the
// returned lock is dropped, so that two such commands run one after the other.
async fn open_for_writing(root: &Path) -> Result<(Store, WriteLock)> {
    let root = root.to_path_buf();
    blocking(move || Store::open_locked(&root, || waiting_for(&root))).await
}

// Takes the store's lock shared for a command that reads many blobs, so that no command
// removes them meanwhile. Without a lock file, or where locking fails, it reads unlocked.
async fn lock_for_reading(store: &Store) -> Result<Option<ReadLock>> {
    let store = store.clone();
    blocking(move || Ok(store.read_lock(|| waiting_for(store.root())))).await
}

fn waiting_for(root: &Path) {
    Stderr.info(&format!(
        "waiting for another enclave command to finish writing to {}",
        root.display()
    ));
}

fn failures(failed: &[(String, String)]) -> Result<()> {
    if failed.is_empty() {
        return Ok(());
    }
    Err(Error::Partial {
        count: failed.len(),
        summary: failed
            .iter()
            .map(|(name, reason)| format!("{name} ({reason})"))
            .collect::<Vec<_>>()
            .join("; "),
    })
}

// Read only by the commands that use it, so a missing file does not stop the others.
fn policy(path: &Option<PathBuf>) -> Result<Option<Arc<Policy>>> {
    path.as_deref()
        .map(|path| Policy::load(path).map(Arc::new))
        .transpose()
}

async fn run(cli: Cli) -> Result<()> {
    let out = Stderr;
    let root = cli.store;
    let jobs = cli.jobs;
    let policy_file = cli.policy;
    match cli.command {
        Command::Add(AddCommand::Image { reference, fetch }) => {
            let (store, _lock) = open_for_writing(&root).await?;
            let reference = Reference::parse(&reference)?;
            let options = fetch.options(policy(&policy_file)?)?;
            let outcome = add_image(&store, &client(jobs)?, &reference, &options, &out).await?;
            let mut extras = String::new();
            if outcome.signature {
                extras.push_str(", signature stored");
            }
            if outcome.referrers > 0 {
                extras.push_str(&format!(", {} referrer(s) stored", outcome.referrers));
            }
            if outcome.verified.is_some() {
                extras.push_str(", verified");
            }
            println!(
                "added {} {} ({} blob(s) fetched, {} already stored{extras})",
                outcome.name, outcome.digest, outcome.fetched, outcome.reused
            );
        }
        Command::Add(AddCommand::Chart {
            name,
            repo,
            version,
            add_images,
            fetch,
            helm,
        }) => {
            let (store, _lock) = open_for_writing(&root).await?;
            let mut options = ChartOptions::new(&repo);
            options.version = version;
            options.referrers = !fetch.no_signatures;
            options.add_images = add_images;
            options.plain_http = fetch.plain_http;
            options.helm = helm.helm;
            options.policy = policy(&policy_file)?;
            options.image = ImageOptions {
                skip_if_present: true,
                ..fetch.options(options.policy.clone())?
            };
            let outcome = add_chart(&store, &client(jobs)?, &name, &options, &out).await?;
            let mut extras = Vec::new();
            if outcome.signature {
                extras.push("signature stored".to_string());
            }
            if outcome.referrers > 0 {
                extras.push(format!("{} referrer(s) stored", outcome.referrers));
            }
            if outcome.verified.is_some() {
                extras.push("verified".to_string());
            }
            if extras.is_empty() {
                println!("added {} {}", outcome.name, outcome.digest);
            } else {
                println!(
                    "added {} {} ({})",
                    outcome.name,
                    outcome.digest,
                    extras.join(", ")
                );
            }
            for image in &outcome.images {
                println!("added {image}");
            }
            failures(&outcome.image_failures)?;
        }
        Command::Add(AddCommand::File {
            source,
            name,
            plain_http,
        }) => {
            let (store, _lock) = open_for_writing(&root).await?;
            let options = FileOptions {
                name,
                plain_http,
                skip_if_present: false,
            };
            let outcome = add_file(&store, &client(jobs)?, &source, &options).await?;
            println!(
                "added {} {} ({} bytes)",
                outcome.name, outcome.digest, outcome.size
            );
        }
        Command::Sync { file, prune, helm } => {
            let manifest = ContentManifest::load(&file)?;
            let (store, _lock) = open_for_writing(&root).await?;
            let base_dir = file.parent().unwrap_or(Path::new("."));
            let report = sync(
                &store,
                &client(jobs)?,
                &manifest,
                base_dir,
                &helm.helm,
                policy(&policy_file)?,
                &out,
            )
            .await?;
            for name in &report.added {
                println!("added    {name}");
            }
            for name in &report.present {
                println!("present  {name}");
            }
            for (name, reason) in &report.failed {
                println!("failed   {name}: {reason}");
            }
            if prune && report.failed.is_empty() {
                let keep = report.named();
                let (removed, gc) = blocking(move || store.retain(&keep)).await?;
                for name in &removed {
                    println!("removed  {name}");
                }
                println!(
                    "pruned {} item(s), {} blob(s) deleted, {} freed",
                    removed.len(),
                    gc.removed,
                    human(gc.freed)
                );
            } else if prune {
                println!("not pruned, because something failed to sync");
            }
            failures(&report.failed)?;
        }
        Command::List { output } => {
            let listings = Store::open_existing(&root)?.list()?;
            match output {
                Output::Json => {
                    let json = serde_json::to_string_pretty(&listings)
                        .map_err(|e| Error::Other(e.to_string()))?;
                    println!("{json}");
                }
                Output::Table => print_table(&listings),
            }
        }
        Command::Remove { name } => {
            let store = Store::open_existing(&root)?;
            let _lock = {
                let store = store.clone();
                blocking(move || store.lock(|| waiting_for(store.root()))).await?
            };
            let (removed, gc) = store.remove(&name)?;
            for name in removed {
                println!("removed {name}");
            }
            println!("{} blob(s) deleted, {} freed", gc.removed, human(gc.freed));
        }
        Command::Verify => {
            let policy = policy(&policy_file)?;
            let store = Store::open_existing(&root)?;
            let _lock = lock_for_reading(&store).await?;
            let mut report = blocking(move || {
                let mut report = store.verify()?;
                if let Some(policy) = policy {
                    let entries = store.entries()?;
                    for entry in &entries {
                        let (name, digest) = (&entry.name, &entry.descriptor.digest);
                        let checked = match entry.kind {
                            Kind::Image => policy.check(&store, name, digest, &entries).map(Some),
                            Kind::Chart => policy.check_chart(&store, name, digest, &entries),
                            _ => continue,
                        };
                        match checked {
                            Ok(Some(verified)) => println!("verified {name}: {}", verified.0),
                            Ok(None) => {}
                            Err(e) => report.problems.push(e.to_string()),
                        }
                    }
                }
                Ok(report)
            })
            .await?;
            report.problems.sort();
            for problem in &report.problems {
                println!("problem: {problem}");
            }
            println!(
                "{} item(s), {} blob(s), {} checked, {} unreferenced blob(s), {} problem(s)",
                report.entries,
                report.blobs,
                human(report.bytes),
                report.unreferenced,
                report.problems.len()
            );
            if !report.problems.is_empty() {
                return Err(Error::Other("the store failed verification".to_string()));
            }
        }
        Command::Save { output } => {
            let store = Store::open_existing(&root)?;
            let _lock = lock_for_reading(&store).await?;
            let target = output.clone();
            let report = blocking(move || archive::save(&store, &target)).await?;
            println!(
                "saved {} item(s), {} blob(s), {} to {}",
                report.entries,
                report.blobs,
                human(report.bytes),
                output.display()
            );
        }
        Command::Load { archive } => {
            let (store, _lock) = open_for_writing(&root).await?;
            let policy = policy(&policy_file)?;
            let report =
                blocking(move || archive::load_with_policy(&store, &archive, policy.as_deref()))
                    .await?;
            println!(
                "loaded {} item(s): {} blob(s) added, {} already stored",
                report.entries, report.blobs_added, report.blobs_present
            );
        }
        Command::Serve(command) => {
            let store = Store::open_existing(&root)?;
            let (listen, router, what, tls) = match command {
                ServeCommand::Registry {
                    listen,
                    log_requests,
                    tls,
                } => (
                    listen,
                    serve::registry::router_with(store, log_requests),
                    "registry",
                    tls.files(),
                ),
                ServeCommand::Files {
                    listen,
                    log_requests,
                    tls,
                } => (
                    listen,
                    serve::files::router_with(store, log_requests),
                    "files",
                    tls.files(),
                ),
            };
            let listener = serve::bind(listen).await?;
            let bound = listener
                .local_addr()
                .map_err(|e| Error::io("reading the listening address", e))?;
            let scheme = if tls.is_some() { "https" } else { "http" };
            out.info(&format!(
                "serving {what} from {} on {scheme}://{bound} (read-only)",
                root.display()
            ));
            match tls {
                Some(tls) => {
                    serve::run_tls(
                        listener,
                        router,
                        tls,
                        serve::TLS_RELOAD_INTERVAL,
                        serve::shutdown_signal(),
                    )
                    .await?
                }
                None => serve::run(listener, router, serve::shutdown_signal()).await?,
            }
        }
        Command::Extract {
            name,
            output,
            platform,
        } => {
            let platform = platform.as_deref().map(Platform::parse).transpose()?;
            let store = Store::open_existing(&root)?;
            let _lock = lock_for_reading(&store).await?;
            let entry = store.resolve(&name)?;
            if entry.kind == enclave::store::Kind::Image {
                let shown = output.display().to_string();
                let item = entry.name.clone();
                let unpacked =
                    blocking(move || unpack::unpack(&store, &entry, platform.as_ref(), &output))
                        .await?;
                for path in &unpacked.skipped {
                    out.warn(&format!(
                        "{path} is a device file or named pipe and was not created"
                    ));
                }
                let platform = unpacked
                    .platform
                    .map(|p| format!(" for {p}"))
                    .unwrap_or_default();
                println!(
                    "unpacked {}{platform} into {shown} ({} layer(s))",
                    item, unpacked.layers
                );
            } else {
                if platform.is_some() {
                    return Err(Error::Other(
                        "--platform applies only to images".to_string(),
                    ));
                }
                let written = blocking(move || extract::extract(&store, &name, &output)).await?;
                println!("wrote {}", written.display());
            }
        }
        Command::Copy { to, plain_http } => {
            let store = Store::open_existing(&root)?;
            let _lock = lock_for_reading(&store).await?;
            let options = CopyOptions { to, plain_http };
            let report = copy(&store, &client(jobs)?, &options, &out).await?;
            println!(
                "pushed {} item(s), {} blob(s) uploaded, {} already there, {} skipped, {} failed",
                report.pushed.len(),
                report.blobs_uploaded,
                report.blobs_present,
                report.skipped.len(),
                report.failed.len()
            );
            failures(&report.failed)?;
        }
    }
    Ok(())
}

// Referrers are counted on the image they are about instead of taking a row each;
// `-o json` lists them all.
fn print_table(listings: &[enclave::store::Listing]) {
    let shown: Vec<&enclave::store::Listing> = listings
        .iter()
        .filter(|l| l.kind != enclave::store::Kind::Referrer.as_str())
        .collect();
    let width = shown
        .iter()
        .map(|l| l.name.len())
        .max()
        .unwrap_or(0)
        .max("NAME".len());
    println!(
        "{:<width$}  {:<9}  {:<19}  {:>10}  {:>9}  PLATFORMS",
        "NAME", "KIND", "DIGEST", "SIZE", "REFERRERS"
    );
    for listing in shown {
        let platforms = if listing.platforms.is_empty() {
            "-".to_string()
        } else {
            listing.platforms.join(",")
        };
        let referrers = listing
            .referrers
            .map_or("-".to_string(), |count| count.to_string());
        println!(
            "{:<width$}  {:<9}  {:<19}  {:>10}  {referrers:>9}  {platforms}",
            listing.name,
            listing.kind,
            &listing.digest.as_str()[..19],
            human(listing.size),
        );
    }
}

fn human(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}
