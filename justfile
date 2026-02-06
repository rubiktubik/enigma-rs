default:
	@just --list

# Script shortcuts
postgres-up:
	sh scripts/postgres.sh up

postgres-down:
	sh scripts/postgres.sh down

run-dev:
	sh scripts/run_dev.sh

# Generic runner: `just script <name> [args...]`
script name *args:
	sh scripts/{{name}} {{args}}
