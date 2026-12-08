use std::{env, fs, path::PathBuf};

fn main() {
    println!("cargo:rerun-if-changed=migrations");
    let mut migrations = Vec::new();
    for entry in fs::read_dir("migrations").expect("migration directory") {
        let path = entry.expect("migration entry").path();
        assert!(path.is_file(), "only simple SQL migration files expected");
        let name = path.file_name().unwrap().to_str().unwrap();
        let (version, description) = name.split_once('_').expect("migration filename");
        let version: i64 = version.parse().expect("migration version");
        assert!(version > 0);
        let description = description.strip_suffix(".sql").expect("SQL extension");
        assert!(!description.ends_with(".up") && !description.ends_with(".down"));
        let description = description.replace('_', " ");
        let sql = fs::read_to_string(&path).expect("migration SQL");
        let no_tx = sql.starts_with("-- no-transaction");
        migrations.push((version, description, sql, no_tx));
    }
    migrations.sort_by_key(|m| m.0);
    assert!(!migrations.is_empty());
    assert!(migrations.windows(2).all(|pair| pair[0].0 < pair[1].0));
    let mut generated = String::from("vec![\n");
    for (version, description, sql, no_tx) in migrations {
        generated.push_str(&format!(
            "Migration::new({version}, Cow::Borrowed({description:?}), MigrationType::Simple, Cow::Borrowed({sql:?}), {no_tx}),\n"
        ));
    }
    generated.push_str("]\n");
    fs::write(
        PathBuf::from(env::var_os("OUT_DIR").unwrap()).join("embedded.rs"),
        generated,
    )
    .expect("generated migrations");
}
