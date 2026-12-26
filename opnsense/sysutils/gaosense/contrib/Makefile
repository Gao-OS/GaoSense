# Both targets use the same staging root. Keep Mix releases out of src/
# (where the OPNsense plugin framework would rewrite *.in files).
PREFIX=		/usr/local/libexec
STAGE=		${DESTDIR}${PREFIX}

install:
	@test -n "${DESTDIR}"
.for key program dir in GAOSENSE_RELEASE gao_sense_web gaosense \
    GAOSENSE_CONFIGD_RELEASE gao_sense_configd gaosense-configd
	@case "${${key}}" in /*) ;; *) \
	    echo 'Set ${key} to an absolute Mix release directory' >&2; exit 1;; esac
	@test ! -e "${STAGE}/${dir}"
	@test -x "${${key}}/bin/${program}"
	@test -x "${${key}}"/erts-*/bin/beam.smp
	@test -s "${${key}}/releases/start_erl.data"
	@test ! -L "${${key}}/releases"
	@mkdir -p "${STAGE}/${dir}"
	@cp -R "${${key}}/." "${STAGE}/${dir}/"
	@rm -f "${STAGE}/${dir}/releases/COOKIE"
	@rm -rf "${STAGE}/${dir}/tmp"
	@chmod -R a+rX,go-w "${STAGE}/${dir}"
.endfor

plist:
	@cd "${STAGE}" && find gaosense gaosense-configd \( -type f -o -type l \) -print | sed 's,^,${PREFIX}/,'
