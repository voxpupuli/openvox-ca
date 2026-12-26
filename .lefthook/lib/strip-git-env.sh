# Sourced by the pre-push test jobs in .lefthook.yml; not a hook script itself.
#
# Defence in depth for the hazard that gives the pre-push hook its teeth: git
# exports GIT_DIR and friends to every hook it runs, they outrank a child
# process's working directory, and a test that shells out to git while
# inheriting them operates on the repository being pushed. The magefile
# suite's fixtures strip them for themselves (fixtureEnv), which is what
# protects them under any other wrapper; this stops a future test that
# forgets from being destructive here, where it matters most.
#
# Captured first, so a failure is visible instead of silently leaving GIT_DIR
# in place: the 2>/dev/null on an `unset $(...)` would redirect unset's own
# stderr, not the substitution's, since expansion happens before redirection.
if local_env="$(git rev-parse --local-env-vars)"; then
	# Unquoted on purpose: one variable name per word.
	# shellcheck disable=SC2086
	[ -n "$local_env" ] && unset $local_env
else
	echo "WARNING: could not enumerate git's local env vars; not stripping them"
fi
