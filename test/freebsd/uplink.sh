# Sourced by pf_preview.sh inside the disposable VNET job only.
# Two independent gateways have the same test endpoint on a loopback alias.
# An ordinary route to the endpoint must never exist on the router.
uplink_checks() {
    echo "Checking monitored routing over two independent uplinks"
    cycles=${GAOSENSE_UPLINK_VNET_CYCLES:-8}
    case "$cycles" in ''|*[!0-9]*|0*) exit 64 ;; esac
    [ "$cycles" -ge 7 ] && [ "$cycles" -le 2000 ] || exit 64
    backup="gs_backup_$$"
    jail -c name="$backup" path=/ persist vnet
    created="$backup $created"
    other=$(ifconfig epair create)
    far=${other%a}b
    ifconfig "$other" vnet "$gw"
    ifconfig "$far" vnet "$backup"
    jexec "$gw" ifconfig "$other" name mismatch2
    jexec "$backup" ifconfig "$far" name peer0
    jexec "$gw" ifconfig mismatch2 inet 198.51.100.1/24 up
    jexec "$backup" ifconfig peer0 inet 198.51.100.9/24 up
    for peer in "$wan" "$backup"; do
        jexec "$peer" ifconfig lo0 inet 203.0.113.8/32 up
    done
    jexec "$wan" route add -net 192.168.1.0/24 192.0.2.1
    jexec "$backup" route add -net 192.168.1.0/24 198.51.100.1
    if jexec "$gw" route -n get 203.0.113.8 >/dev/null 2>&1; then exit 1; fi
    for name in GS23A GS23B; do
        path="/var/run/dpinger_$name.sock"
        [ ! -e "$path" ] && [ ! -L "$path" ] || exit 1
    done
    umask 077
    printf 'up\n' > "$run/lab-health"
    # Fixed local dpinger protocol peers. No test interface in the release.
    # The monitor result changes independently of the working TCP endpoints.
    jexec "$gw" /usr/bin/env -i PATH=/bin:/usr/bin:/sbin:/usr/sbin HOME=/nonexistent \
        ERL_FLAGS='+S 1:1 +fnu' RELEASE_DISTRIBUTION=none RELEASE_TMP="$run" \
        RELEASE_COOKIE="$(openssl rand -hex 32)" \
        /usr/local/libexec/gaosense-configd/bin/gao_sense_configd eval '
        root = "/var/run/gaosense-gateway/lab-health"
        tasks = for name <- ~w(GS23A GS23B) do
          Task.async(fn ->
            path = "/var/run/dpinger_" <> name <> ".sock"
            {:ok, listen} = :gen_tcp.listen(0, [:binary, active: false, ifaddr: {:local, path}])
            Stream.repeatedly(fn -> :gen_tcp.accept(listen, 1000) end)
            |> Enum.reduce_while(nil, fn result, _ ->
              case File.read(root) do
                {:ok, data} ->
                  if match?({:ok, _}, result) do
                    {:ok, peer} = result
                    loss = case String.trim(data) do
                      "all" -> 100
                      ^name -> 100
                      "slow" when name == "GS23A" -> 20
                      _ -> 0
                    end
                    :gen_tcp.send(peer, "#{name} 400 20 #{loss}\n")
                    :gen_tcp.close(peer)
                  end
                  {:cont,nil}
                _ -> {:halt,nil}
              end
            end)
            :gen_tcp.close(listen)
            File.rm(path)
          end)
        end
        Enum.each(tasks,&Task.await(&1, :infinity))
        ' &
    monitors=$!
    for n in $(jot 30); do
        if [ -S /var/run/dpinger_GS23A.sock ] && [ -S /var/run/dpinger_GS23B.sock ]; then break; fi
        kill -0 "$monitors"
        sleep 1
    done

    cat > "$run/lab-policy" <<'JSON'
{"version":1,"lan":"mismatch0","source":"192.168.1.2","destination":"203.0.113.8",
"protocol":"tcp","port":9288,
"primary":{"device":"mismatch1","gateway":"192.0.2.9","monitor":"GS23A"},
"backup":{"device":"mismatch2","gateway":"198.51.100.9","monitor":"GS23B"}}
JSON
    mv "$run/lab-policy" "$run/enable-uplink.json"
    await_path primary 192.0.2.9
    check_endpoint "$wan"
    echo "Verified legacy single-flow grant"
    # All three filters share the same two monitored links. The first
    # prefers A, the second balances 2:1, and the last prefers B.
    cat > "$run/lab-policy" <<'JSON'
{"version":2,"lan":"mismatch0",
 "links":[{"device":"mismatch1","gateway":"192.0.2.9","monitor":"GS23A"},
          {"device":"mismatch2","gateway":"198.51.100.9","monitor":"GS23B"}],
 "groups":[[{"link":1,"tier":1,"weight":1},{"link":2,"tier":2,"weight":1}],
           [{"link":1,"tier":1,"weight":2},{"link":2,"tier":1,"weight":1}],
           [{"link":1,"tier":2,"weight":1},{"link":2,"tier":1,"weight":1}]],
 "rules":[{"source":"192.168.1.2","destination":"203.0.113.8","protocol":"tcp","port":9288,"group":1},
          {"source":"192.168.1.2","destination":"203.0.113.8","protocol":"tcp","port":9289,"group":2},
          {"source":"192.168.1.2","destination":"203.0.113.8","protocol":"tcp","port":9290,"group":3}]}
JSON
    mv "$run/lab-policy" "$run/enable-uplink.json"
    await_path ready 192.0.2.9
    check_endpoint "$backup" 9290
    check_distribution
    pid=$(cat /var/run/gaosense-gateway-child.pid)
    start=$(date +%s)
    sample_path
    # Degradation alone leaves an active member in place. Wait for the
    # reported health, not a fixed delay relative to the writer timer.
    healthy=$(pf -P -a gaosense_uplink -sr)
    set_health slow
    await_health '"links":["degraded","up"]'
    test "$(printf '%s\n' "$report" | grep -oF '"reason":"degraded"' | wc -l)" -eq 2
    test "$healthy" = "$(pf -P -a gaosense_uplink -sr)"
    check_endpoint "$wan"
    set_health up
    await_health '"links":["up","up"]'
    check_changes 1 1 1
    for iteration in $(jot "$cycles"); do
        # Alternate the affected path. Only the first rule prefers A and
        # only the third prefers B. The weighted pool must follow both.
        if [ "$((iteration % 2))" -eq 1 ]; then
            impaired=GS23A survivor=$backup standby=198.51.100.9 restored=$wan preferred=192.0.2.9 row=1 port=9288
        else
            impaired=GS23B survivor=$wan standby=192.0.2.9 restored=$backup preferred=198.51.100.9 row=3 port=9290
        fi
        echo "Uplink traffic cycle $iteration withdrawing $impaired"
        set_health "$impaired"
        await_path ready "$standby" "$row"
        check_endpoint "$survivor" "$port"
        if [ "$iteration" -le 2 ]; then
            check_endpoint "$survivor" 9289
            # One path serves all three rules. The groups disagree on why.
            report=$(control uplink_status)
            for reason in fallback reduced preferred; do
                printf '%s\n' "$report" | grep -qF "\"reason\":\"$reason\""
            done
            printf '%s\n' "$report" | grep -qF '"previous":[1,2]'
        fi
        sample_path
        set_health up
        await_path ready "$preferred" "$row"
        check_endpoint "$restored" "$port"
        sample_path
    done
    # Count only verified membership changes, including initial activation.
    # Both single-path groups hold their preference on the other link loss.
    check_changes "$((1+2*((cycles+1)/2)))" "$((1+2*cycles))" "$((1+2*(cycles/2)))"
    echo "Verified degradation, alternating loss and independent group counters"
    set_health all
    await_path blocked 'block '
    control uplink_status | grep -qF '"reason":"outage"'
    # Both targets still accept TCP. A failed connection must be due to
    # the policy, not to an absent listener on either upstream.
    jexec "$wan" /bin/timeout 9 nc -4 -d -l 203.0.113.8 9288 >/dev/null &
    primary_listener=$!
    jexec "$backup" /bin/timeout 9 nc -4 -d -l 203.0.113.8 9288 >/dev/null &
    backup_listener=$!
    sleep 1
    for peer in "$wan" "$backup"; do
        jexec "$peer" sockstat -4 -l -P tcp -p 9288 | grep -qF '203.0.113.8:9288'
    done
    if jexec "$lan" nc -4 -n -z -w 2 -s 192.168.1.2 203.0.113.8 9288; then exit 1; fi
    kill -0 "$primary_listener"
    kill -0 "$backup_listener"
    if wait "$primary_listener"; then exit 1; fi
    if wait "$backup_listener"; then exit 1; fi
    sample_path
    elapsed=$(($(date +%s) - start))
    test "$elapsed" -ge 300
    awk -v duration="$elapsed" -v expected="$((cycles*2+2))" '
        NR==1 {rss=$1; fds=$2}
        {if ($1>mr) mr=$1; if ($2>mf) mf=$2}
        END {
            if (NR!=expected || mr>rss+65536 || mf>fds+24) exit 1
            printf "Uplink soak %d seconds RSS KiB %d to %d peak %d descriptors %d to %d peak %d\n",duration,rss,$1,mr,fds,$2,mf
        }' "$run/lab-samples"
    # An abrupt exit leaves the boot-local journal and the anchor behind.
    # Verify that the replacement writer can reclaim the complete generation.
    case "$pid" in ''|*[!0-9]*) exit 1 ;; esac
    test "$pid" -gt 1
    test "$(jexec "$gw" /bin/ps -p "$pid" -o ucomm= | tr -d ' ')" = beam.smp
    jexec "$gw" /bin/kill -KILL "$pid"
    set_health up
    await_path ready 192.0.2.9
    test "$pid" != "$(cat /var/run/gaosense-gateway-child.pid)"
    report=$(control uplink_status)
    test "$(printf '%s\n' "$report" | grep -oF '"previous":[]' | wc -l)" -eq 3
    check_endpoint "$wan"
    check_endpoint "$backup" 9290
    check_distribution
    echo "Verified writer crash recovery with the existing multi-rule anchor"
    rm "$run/enable-uplink.json"
    for n in $(jot 20); do
        test -e "$run/uplink-owned.json" || break
        sleep 1
    done
    test ! -e "$run/uplink-owned.json"
    test -z "$(pf -P -a gaosense_uplink -sr)"
    test "$parent" = "$(pf -P -sr; pf -P -sn)"
    if jexec "$gw" route -n get 203.0.113.8 >/dev/null 2>&1; then exit 1; fi
    rm "$run/lab-health"
    wait "$monitors"
    echo "Verified $((cycles*2)) policy switches with TCP, both paths lost, grant withdrawal and unchanged parent"
}

set_health() {
    printf '%s\n' "$1" > "$run/lab-health.next"
    mv "$run/lab-health.next" "$run/lab-health"
}

await_health() {
    for n in $(jot 30); do
        report=$(control uplink_status)
        if printf '%s\n' "$report" | grep -qF "$1"; then return 0; fi
        sleep 1
    done
    diagnose
}

check_changes() {
    report=$(control uplink_status)
    changes=$(printf '%s\n' "$report" | grep -oE '"changes":[0-9]+' | cut -d: -f2 | paste -sd ' ' -)
    echo "Uplink changes in grant order $changes"
    test "$changes" = "$1 $2 $3"
}

await_path() {
    for n in $(jot 75); do
        # Match the affected policy. Other groups can use the opposite
        # gateway in the same generation.
        rules=$(pf -P -a gaosense_uplink -sr)
        if printf '%s\n' "$rules" | sed -n "${3:-1}p" | grep -qF "$2"; then
            case "$1" in
                ready) test "$(printf '%s\n' "$rules" | grep -c '^pass ')" -eq 3 || { sleep 1; continue; } ;;
                blocked) test "$(printf '%s\n' "$rules" | grep -c '^block ')" -eq 3 || { sleep 1; continue; } ;;
            esac
            control uplink_status | grep -qF "\"status\":\"$1\"" && return 0
        fi
        sleep 1
    done
    control uplink_status || true
    pf -P -a gaosense_uplink -sr
    printf '%s\n' 'pass in quick on mismatch0 route-to { (mismatch1 192.0.2.9), (mismatch1 192.0.2.9), (mismatch2 198.51.100.9) } round-robin inet proto tcp from 192.168.1.2 to 203.0.113.8 port 9289 keep state' |
        pf -P -a gaosense_uplink -o none -nvf - || true
    jexec "$gw" ifconfig -f inet:cidr -a
    diagnose
}

check_endpoint() {
    # Only the expected upstream listens on this port for this connection.
    jexec "$1" /bin/timeout 10 nc -4 -d -l 203.0.113.8 "${2:-9288}" >/dev/null &
    endpoint=$!
    sleep 1
    jexec "$lan" nc -4 -n -z -w 3 -s 192.168.1.2 203.0.113.8 "${2:-9288}" || diagnose
    wait "$endpoint"
}

check_distribution() {
    # Keep both receivers available while six distinct TCP states are made.
    # Each sends a unique payload. Check both the ratio and exact delivery.
    jexec "$wan" /bin/timeout 24 nc -4 -d -k -l 203.0.113.8 9289 > "$run/primary-rx" &
    first_rx=$!
    jexec "$backup" /bin/timeout 24 nc -4 -d -k -l 203.0.113.8 9289 > "$run/backup-rx" &
    second_rx=$!
    sleep 1
    jot 6 > "$run/tx"
    for seq in $(cat "$run/tx"); do
        printf '%s\n' "$seq" | jexec "$lan" nc -4 -N -n -w 3 -s 192.168.1.2 203.0.113.8 9289 || diagnose
    done
    if wait "$first_rx"; then exit 1; fi
    if wait "$second_rx"; then exit 1; fi
    cat "$run/primary-rx" "$run/backup-rx" | sort -n | cmp - "$run/tx"
    test "$(wc -l < "$run/primary-rx")" -eq 4
    test "$(wc -l < "$run/backup-rx")" -eq 2
    echo "Verified 2:1 weighted PF pool delivered four and two TCP payloads"
}

sample_path() {
    test "$pid" = "$(cat /var/run/gaosense-gateway-child.pid)"
    # Every reported switch must have settled on one digest. An interrupted
    # swap with different old and new digests is not confirmed.
    awk -F'"' 'NR != 1 || NF != 5 || $2 != $4 || length($2) != 64 {exit 1}
        END {if (NR != 1) exit 1}' "$run/uplink-owned.json"
    test "$parent" = "$(pf -P -sr; pf -P -sn)"
    rss=$(ps -p "$pid" -o rss= | tr -d ' ')
    fds=$(procstat -f "$pid" | awk '$3 ~ /^[0-9]+$/ {n++} END {print n+0}')
    test "$fds" -gt 0 && test "$rss" -gt 0 || exit 1
    printf '%s %s\n' "$rss" "$fds" >> "$run/lab-samples"
}
