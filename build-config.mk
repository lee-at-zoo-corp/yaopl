.PHONY: FORCE_BUILD_CHECK
FORCE_BUILD_CHECK:

# Keep the timestamp when the effective build options are unchanged.
define write-build-config
	@mkdir -p "$(@D)"
	@printf '%s\n' '$(subst ','"'"',$(1))' > "$@.tmp"
	@if cmp -s "$@.tmp" "$@"; then rm -f "$@.tmp"; else mv -f "$@.tmp" "$@"; fi
endef
