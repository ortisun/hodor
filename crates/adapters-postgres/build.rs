fn main() {
    // sqlx::migrate! tracks the files it embedded. Also pick up new files.
    println!("cargo::rerun-if-changed=../../migrations");
}
