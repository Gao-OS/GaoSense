# The plugins framework calls both targets with the same staging root.
# Keep the native release out of src/ (where *.in files get rewritten).
PREFIX=		/usr/local/libexec/gaosense
STAGE=		${DESTDIR}${PREFIX}

install:
	@case "${GAOSENSE_RELEASE}" in /*) ;; *) \
	    echo 'Set GAOSENSE_RELEASE to an absolute Mix release directory' >&2; exit 1;; esac
	@test -n "${DESTDIR}" && test ! -e "${STAGE}"
	@test -x "${GAOSENSE_RELEASE}/bin/gao_sense_web"
	@test -x "${GAOSENSE_RELEASE}"/erts-*/bin/beam.smp
	@test -s "${GAOSENSE_RELEASE}/releases/start_erl.data"
	@test ! -L "${GAOSENSE_RELEASE}/releases"
	@mkdir -p "${STAGE}"
	@cp -R "${GAOSENSE_RELEASE}/." "${STAGE}/"
	@rm -f "${STAGE}/releases/COOKIE"
	@rm -rf "${STAGE}/tmp"
	@chmod -R a+rX,go-w "${STAGE}"

plist:
	@cd "${STAGE}" && find . \( -type f -o -type l \) -print | sed 's,^\.,${PREFIX},'
