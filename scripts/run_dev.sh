export ADMIN_EMAIL=admin@example.com
export DATABASE_URL="postgres://postgres:postgres@localhost:5432/enigma"
# export KEK_CURRENT_B64="$(openssl rand -base64 32)"
export KEK_CURRENT_B64="4q+RLQHBIHet8qnRMiqYc3CYahy3UUL9VPcpnTY63cg="
export KEK_CURRENT_ID="dev"
cargo run
