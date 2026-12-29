//! Finding and adding the images a chart needs, with and without a helm binary.

mod common;

use std::path::{Path, PathBuf};

use common::*;
use enclave::chart::{add_chart, ChartOptions};
use enclave::serve;
use enclave::store::Kind;

// Every test here starts processes, and most write the script they run. A process started
// while another test's script is still open for writing inherits that descriptor until it
// execs, and running the script in that moment fails with "Text file busy". The tests
// therefore take turns: each holds this for as long as its setup lives.
static PROCESSES: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

struct Setup {
    dir: tempfile::TempDir,
    registry: Server,
    _turn: tokio::sync::MutexGuard<'static, ()>,
}

// The chart names one image in its annotation and another only in a template.
async fn setup() -> Setup {
    let turn = PROCESSES.lock().await;
    let dir = tempfile::tempdir().unwrap();
    let source = new_store(dir.path(), "source");
    put_image(&source, "registry.example.test/team/annotated:1.0", 51);
    put_image(&source, "registry.example.test/team/templated:2.0", 52);
    let registry = start(serve::registry::router(source.clone())).await;

    let host = registry.host();
    let chart_yaml = format!(
        "apiVersion: v2\nname: app\nversion: 0.1.0\nannotations:\n  helm.sh/images: |\n    - name: annotated\n      image: {host}/team/annotated:1.0\n"
    );
    let values = format!("image: {host}/team/templated:2.0\n");
    let archive = package_chart(&[
        ("app/Chart.yaml", chart_yaml.as_str()),
        ("app/values.yaml", values.as_str()),
        (
            "app/templates/pod.yaml",
            "apiVersion: v1\nkind: Pod\nmetadata:\n  name: {{ .Release.Name }}\nspec:\n  containers:\n    - name: app\n      image: {{ .Values.image }}\n",
        ),
    ]);
    put_chart(&source, &archive);
    Setup {
        dir,
        registry,
        _turn: turn,
    }
}

fn options(setup: &Setup, helm: &Path) -> ChartOptions {
    let mut options = ChartOptions::new(&format!("oci://{}", setup.registry.host()));
    options.plain_http = true;
    options.add_images = true;
    options.image.plain_http = true;
    options.helm = helm.to_path_buf();
    options
}

fn image_names(store: &enclave::store::Store) -> Vec<String> {
    store
        .entries()
        .unwrap()
        .into_iter()
        .filter(|e| e.kind == Kind::Image)
        .map(|e| e.name)
        .collect()
}

#[tokio::test]
async fn without_helm_only_the_annotation_is_used_and_that_is_said() {
    let setup = setup().await;
    let target = new_store(setup.dir.path(), "target");
    let recorder = Recorder::default();
    let missing = setup.dir.path().join("no-such-helm");
    let outcome = add_chart(
        &target,
        &client(),
        "app",
        &options(&setup, &missing),
        &recorder,
    )
    .await
    .unwrap();

    assert!(outcome.image_failures.is_empty());
    assert_eq!(
        image_names(&target),
        vec![format!("{}/team/annotated:1.0", setup.registry.host())]
    );
    let said = recorder.text();
    assert!(said.contains("helm is not on PATH"), "{said}");
    assert!(
        said.contains("only the helm.sh/images annotation was used"),
        "{said}"
    );
    assert_verified(&target);
}

#[cfg(unix)]
fn fake_helm(dir: &Path, script_body: &str) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let path = dir.join("fake-helm");
    std::fs::write(&path, format!("#!/bin/sh\n{script_body}\n")).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    path
}

#[cfg(unix)]
#[tokio::test]
async fn rendered_manifests_add_images_the_annotation_does_not_list() {
    let setup = setup().await;
    let host = setup.registry.host();
    // Stands in for helm: checks how it is called and prints a rendered manifest.
    let helm = fake_helm(
        setup.dir.path(),
        &format!(
            "[ \"$1\" = template ] && [ -f \"$3\" ] || exit 9\nprintf 'kind: Pod\\nspec:\\n  containers:\\n    - image: \"{host}/team/templated:2.0\"\\n'"
        ),
    );
    let target = new_store(setup.dir.path(), "target");
    let outcome = add_chart(
        &target,
        &client(),
        "app",
        &options(&setup, &helm),
        &Recorder::default(),
    )
    .await
    .unwrap();

    assert!(
        outcome.image_failures.is_empty(),
        "{:?}",
        outcome.image_failures
    );
    assert_eq!(
        image_names(&target),
        vec![
            format!("{host}/team/annotated:1.0"),
            format!("{host}/team/templated:2.0"),
        ]
    );
    assert_verified(&target);
}

#[cfg(unix)]
#[tokio::test]
async fn a_failing_render_falls_back_to_the_annotation() {
    let setup = setup().await;
    let helm = fake_helm(
        setup.dir.path(),
        "echo 'Error: values are required' >&2\nexit 1",
    );
    let target = new_store(setup.dir.path(), "target");
    let recorder = Recorder::default();
    add_chart(
        &target,
        &client(),
        "app",
        &options(&setup, &helm),
        &recorder,
    )
    .await
    .unwrap();
    assert_eq!(image_names(&target).len(), 1);
    let said = recorder.text();
    assert!(said.contains("helm template failed"), "{said}");
    assert!(said.contains("values are required"), "{said}");
}

#[cfg(unix)]
#[tokio::test]
async fn an_image_that_cannot_be_pulled_is_reported_and_the_rest_are_added() {
    let setup = setup().await;
    let host = setup.registry.host();
    let helm = fake_helm(
        setup.dir.path(),
        &format!("printf '    image: {host}/team/gone:1.0\\n'"),
    );
    let target = new_store(setup.dir.path(), "target");
    let outcome = add_chart(
        &target,
        &client(),
        "app",
        &options(&setup, &helm),
        &Recorder::default(),
    )
    .await
    .unwrap();
    assert_eq!(outcome.images.len(), 1);
    assert_eq!(outcome.image_failures.len(), 1);
    assert!(outcome.image_failures[0].0.ends_with("/team/gone:1.0"));
}

// Runs only where a real helm is installed; the cases above cover the logic without it.
#[tokio::test]
async fn real_helm_renders_the_chart_when_it_is_installed() {
    let setup = setup().await;
    let installed = std::process::Command::new("helm")
        .arg("version")
        .output()
        .is_ok_and(|output| output.status.success());
    if !installed {
        eprintln!("skipped: helm is not installed");
        return;
    }
    let target = new_store(setup.dir.path(), "target");
    let outcome = add_chart(
        &target,
        &client(),
        "app",
        &options(&setup, Path::new("helm")),
        &Recorder::default(),
    )
    .await
    .unwrap();
    assert!(
        outcome.image_failures.is_empty(),
        "{:?}",
        outcome.image_failures
    );
    assert_eq!(image_names(&target).len(), 2);
}
