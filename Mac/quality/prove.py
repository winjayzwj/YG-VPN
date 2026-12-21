"""Check actual Rust truth tables and separately named mathematical models.
Run from Mac/ after building the contract_facts example. No external services.
"""
import json
import sys
from itertools import product
from z3 import And, Bool, Bools, If, Implies, Int, Ints, Not, Or, Solver, sat, unsat

facts = json.load(sys.stdin)
proved, witnesses = [], {}


def prove(name, premise, claim):
    solver = Solver()
    solver.set(timeout=15000)
    solver.add(premise)
    if solver.check() != sat:
        raise AssertionError(f"{name}: premise unsatisfiable or unknown")
    solver.add(Not(claim))
    verdict = solver.check()
    if verdict != unsat:
        raise AssertionError(f"{name}: {verdict} {solver.model() if verdict == sat else solver.reason_unknown()}")
    proved.append(name)


def witness(name, *terms):
    s = Solver()
    s.add(*terms)
    if s.check() != sat:
        raise AssertionError(f"expected a counterexample for {name}")
    witnesses[name] = {d.name(): str(s.model()[d]) for d in s.model().decls()}


def table(key, variables, domains):
    """Require a total, single-valued relation before asking Z3 about safety."""
    rows = facts[key]
    values = {}
    for row in rows:
        if len(row) != len(variables):
            raise AssertionError(key)
        x = tuple(row[:len(domains)])
        if values.setdefault(x, row) != row:
            raise AssertionError(f"nondeterminism: {key} {x}")
    if set(product(*domains)) != set(values):
        raise AssertionError(f"uncovered input classes: {key}")
    return Or(*(And(*(v == value for v, value in zip(variables, row))) for row in values.values()))


bits = [False, True]
p, op, q = Ints("state action next_state")
late, ok, online, obsolete = Bools("late accepted online old_generation_current")
step = table("state", [p, op, late, q, ok, online, obsolete], [range(5), range(8), bits])
idle, starting, live, blocked, stopping = range(5)
start, cancel, ready, stopped, block, retry, sample, stage = range(8)
valid = And(p >= idle, p <= stopping)
initial = table("initial", [p, online, obsolete], [])
prove("link.initial", initial, And(p == idle, Not(online), Not(obsolete)))
prove("link.inductive_phase_range", And(valid, step), And(q >= idle, q <= stopping))
prove("link.exact_online", step, online == (q == live))
prove("link.old_generation_inactive", step, Not(obsolete))
prove("link.ignored_events_preserve_phase", And(step, Not(ok)), p == q)
prove("link.stale_is_ignored", And(step, late, op >= ready), And(Not(ok), p == q))
prove("link.single_start", And(step, op == start), ok == (p == idle))
prove("link.cancel_idempotent", And(step, op == cancel), q == If(p == idle, idle, stopping))
prove("link.no_resurrection_after_cancel", And(step, p == stopping), Or(q == stopping, q == idle))
prove("link.no_resurrection_after_block", And(step, p == blocked), Or(q == blocked, q == stopping, q == idle))
prove("link.verified_only_online", And(step, op == sample), ok == And(Not(late), p == live))
prove("link.progress_only_starting", And(step, op == stage), ok == And(Not(late), p == starting))
prove("link.connected_only_from_starting", And(step, op == ready, ok), And(p == starting, q == live))
prove("link.retry_rechecks", And(step, op == retry, ok), And(p == live, q == starting))
prove("link.block_only_from_active", And(step, op == block, ok), And(Or(p == starting, p == live), q == blocked))
prove("link.stop_clears_every_active_phase", And(step, op == stopped, Not(late), p != idle), And(ok, q == idle))

a, b, pin, age = Ints("first second expected age_ns")
global_mode, usable, certified = Bools("global_mode usable verified")
limit = 90_000_000_000
egress = table("exits", [a,b,pin,global_mode,age,usable,certified],
               [range(4),range(4),range(4),bits,[0,limit-1,limit,limit+1,2**64-1]])
# 0 is missing, 1..3 represent the equality classes of three public IPv4s.
prove("ip.no_conflicting_witnesses", And(egress, a!=0, b!=0, a!=b), Not(usable))
prove("ip.requires_at_least_one_witness", And(egress, a==0, b==0), Not(usable))
prove("ip.fixed_must_match", And(egress, usable, pin!=0), And(Or(a==0,a==pin),Or(b==0,b==pin)))
prove("ip.exact_certificate", egress, certified == And(global_mode,pin!=0,a==pin,b==pin,age<=limit))
prove("ip.partial_is_not_certified", And(egress,Or(a==0,b==0)),Not(certified))
prove("ip.no_old_result", And(egress,age>limit),Not(certified))

mode = Int("mode")
udp, pinned, http, wg, tunnel, direct, local, reject_udp, reject6, guarded, terminal, loopback = Bools(
    "udp pinned http wireguard tun direct local reject_udp reject6 guarded terminal_reject loopback")
# Three protocols, with no impossible HTTP+WireGuard row.
for row in facts["rules"]:
    row[3:5] = [int(row[3]) + 2*int(row[4])]
protocol = Int("protocol")
policy = table("rules",[mode,udp,pinned,protocol,tunnel,direct,local,reject_udp,reject6,guarded,terminal,loopback],
               [range(3),bits,bits,range(3)])
prove("policy.global_no_direct",And(policy,mode==0),And(tunnel,Not(direct),Not(local)))
prove("policy.direct_only_in_app_mode",policy,direct==(mode==1))
prove("policy.local_no_tun",policy,And(local==(mode==2),tunnel==Not(local)))
prove("policy.no_lan_listener",policy,loopback)
prove("policy.no_unsupported_udp_fallback",policy,reject_udp==Or(protocol==1,Not(udp)))
prove("policy.ipv4_pin_blocks_v6",And(policy,pinned),reject6)
prove("policy.ipv4_only_wg",And(policy,protocol==2),reject6)
prove("policy.pin_guard",policy,guarded==And(pinned,mode!=1))
prove("policy.terminal_reject",policy,terminal)
owned,same,allowed=Bools("valid_name owned_v4 accepted_route")
v6=Int("v6_class")
routes=table("routes",[owned,same,v6,allowed],[bits,bits,range(3)])
prove("routes.same_device",routes,allowed==And(owned,same,v6!=2))

is_local, tun_up, lan, rule, extra, accepted, ready_socket = Bools(
    "want_local tun_up allow_lan mode_rule extra_listener accepted ready_socket")
port = Int("port_class")
listeners = table("listeners", [is_local, tun_up, lan, rule, extra, port, accepted, ready_socket],
                  [bits] * 5 + [range(3)])
safe = And(Not(lan), rule, Not(extra))
# port classes: disabled, configured mixed port, unrelated port
prove("startup.exact_local_policy", And(listeners, is_local),
      ready_socket == And(safe, Not(tun_up), port == 1))
prove("startup.exact_tun_policy", And(listeners, Not(is_local)),
      ready_socket == And(safe, tun_up, port == 0))
prove("startup.no_mode_or_listener_drift", And(listeners, Not(safe)), Not(accepted))
prove("startup.pending_only_when_inactive", And(listeners, accepted, Not(ready_socket)),
      And(Not(tun_up), port == 0))
prove("startup.wrong_mixed_port_is_terminal", And(listeners, port == 2), Not(accepted))
witness("previous.tun_enabled_with_another_listener", listeners, Not(is_local),
        tun_up, rule, Not(lan), extra, port == 0, Not(accepted))
witness("previous.reject_without_rules_does_not_block", listeners, Not(rule), Bool("selector_reject"),
        Not(is_local), tun_up, Not(lan), Not(ready_socket))

old_a, old_b, new_a, new_b = Ints("old_a old_b new_a new_b")
carried, pin_ok, starred, distinct, belongs, stable, exists = Bools(
    "id_carried pin_consistent favorite distinct_ids same_source no_silent_redirect selection_exists")
refresh = table("refresh", [old_a, old_b, new_a, new_b, carried, pin_ok, starred,
                             distinct, belongs, stable, exists],
                [range(3), range(3), range(1, 3), range(3)])
one_name = And(old_a + old_b == 1, new_a + new_b == 1)
one_server = And(old_a == 1, new_a == 1)
prove("refresh.one_to_one_only", refresh, carried == Or(one_name, one_server))
prove("refresh.exact_pin_and_star", refresh, And(pin_ok, starred == carried))
prove("refresh.unique_ids", refresh, distinct)
prove("refresh.correct_source", refresh, belongs)
prove("refresh.pinned_selection_is_never_redirected", refresh, stable)
prove("refresh.selection_resolves", refresh, exists)

rename, star, password, username, source, pinned_ip, selected_new, unchanged = Bools(
    "rename star changed_password changed_user changed_source changed_pin selected_new unchanged")
added_count, length = Ints("added_count length")
imports = table("imports", [rename, star, password, username, source, pinned_ip,
                            added_count, selected_new, length, unchanged], [bits]*6)
new_identity = Or(password, username, source, pinned_ip)
prove("import.full_identity_equality", imports, added_count == If(new_identity, 1, 0))
prove("import.duplicates_added_at_most_once", imports, And(length == 1 + added_count, length <= 2))
prove("import.new_selection_only_on_add", imports, selected_new == new_identity)
prove("import.existing_node_unchanged", imports, unchanged)

pinned_old, reload, populated, manual, hold, automatic, active, pending = Bools(
    "lost_pin reloaded repopulated manual_choice hold_before automatic selected hold_after")
choice = table("selection", [pinned_old, reload, populated, manual, hold, automatic, active, pending], [bits] * 4)
prove("selection.persist_after_revoke", choice, hold == pinned_old)
prove("selection.empty_preserves_hold", And(choice, Not(populated)), And(pending == hold, Not(active)))
prove("selection.no_automatic_redirect", choice, automatic == And(populated, Not(hold)))
prove("selection.explicit_recovery", choice, active == And(populated, Or(Not(hold), manual)))
prove("selection.hold_cleared_only_by_choice", choice, pending == And(hold, Not(And(populated, manual))))
witness("previous.empty_catalogue_resets_pin", choice, hold, populated, Not(manual), Not(active))

v6_local, v6_allowed, fixed_v4, blocked6, dns6, source6 = Bools(
    "ipv6_address ipv6_allowed fixed_v4 ipv6_reject dns6 source6")
family = table("wireguard", [v6_local, v6_allowed, fixed_v4, blocked6, dns6, source6], [bits]*3)
prove("wireguard.allowed_local_address", family, source6 == And(v6_local, v6_allowed))
prove("wireguard.reject_disallowed_family", family, blocked6 == Or(Not(source6), fixed_v4))
prove("wireguard.dns_agrees_with_route", family, dns6 == Not(blocked6))
witness("previous.ipv6_address_without_route", family, v6_local, Not(v6_allowed), Not(fixed_v4), blocked6)

# These are abstract equations, not a proof about the OS, TLS or Rust compiler.
m = 2**64-1
g, old, h, scaled, nanos, delta = Ints("generation old history scaled ns delta")
prove("model.checked_generation", And(0<=old,old<=g,g<m),And(g+1>old,g+1<=m))
prove("model.history_capacity_inductive",And(h>=0,h<=60),If(h==60,h,h+1)<=60)
prove("model.rate_intermediate_fits_u128",
      And(0<=delta,delta<=m,50_000_000<=nanos,nanos<=(m+1)*10**9,scaled==delta*10**9+nanos/2),
      And(scaled>=0,scaled<2**128))
prev, removed, added = Ints("previous removed added")
after = prev-removed+added
capacity = And(prev<=1000,removed>=0,removed<=prev,added>=0)
prove("model.final_capacity",And(capacity,after<=1000),And(after>=0,after<=1000))
n0,n1,full0,full1 = Ints("old_names new_names old_endpoints new_endpoints")
matching = And(n0>=full0,full0>=1,n1>=full1,full1>=1)
inherited = Or(And(n0==1,n1==1),And(full0==1,full1==1))
prove("model.no_ambiguous_inheritance",And(matching,inherited),And(full0==1,full1==1))
owner, peer, sent, child, expected = Ints("owner peer claimed current_pid expected_pid")
file_ok=Bool("same_config")
stop=And(owner==peer,owner==sent,child==expected,file_ok)
prove("model.stop_matches_identity",And(stop,owner>0,child>0),And(peer==sent,expected>0,file_ok))

# Model the connection worker's bounded retry loop separately from Link.
# A lost core may start recovery. Only a transient error can repeat a failed attempt.
attempt, budget, delay = Ints("attempt retry_limit delay")
enabled, lost, temporary, cancelled, rejected = Bools("auto lost transient cancelled rejected")
scope = And(budget == If(enabled, 2, 0), 0 <= attempt, attempt <= budget)
again = And(Not(cancelled), Not(rejected), attempt < budget, Or(lost, And(attempt > 0, temporary)))
retrying = And(scope, again, delay == (attempt + 1) * 2)
prove("model.retry_bound", retrying, And(attempt + 1 <= 2, budget - (attempt + 1) < budget - attempt))
prove("model.backoff_schedule", retrying, Or(And(attempt == 0, delay == 2), And(attempt == 1, delay == 4)))
prove("model.no_retry_after_stop_or_block", And(scope, Or(cancelled, rejected)), Not(again))
prove("model.no_retry_initial_failure", And(scope, attempt == 0, Not(lost)), Not(again))
prove("model.transient_second_chance", And(scope, attempt == 1, temporary, Not(cancelled), Not(rejected)), again)
witness("previous.first_timeout_ends_recovery", retrying, attempt == 1, temporary, Not(lost))

# A held session is released only on cancellation, known loss or failure to
# re-establish REJECT. A changed route alone must never release it.
selector, applied, purged, confirmed, drift, checked = Bools(
    "selector_reject applied purge_ok readback route_changed owner_ok")
restored = And(applied, purged, confirmed)
kept = And(rejected, Not(cancelled), checked, Or(selector, restored))
prove("model.route_change_cannot_release_reject", And(rejected, Not(cancelled), checked, drift, selector), kept)
prove("model.repair_needs_all_confirmations", And(kept, Not(selector)), And(applied, purged, confirmed))
prove("model.foreign_session_never_confirmed", And(rejected, Not(checked)), Not(kept))
witness("previous.route_drift_releases_held_guard", kept, selector, drift)
witness("previous.device_name_cannot_identify_owner", routes, allowed, Not(checked))
witness("previous.two_failed_samples_do_not_imply_exit", Bool("two_missed_samples"), Not(lost), checked)
space, minimum, ideal = Ints("available minimum ideal")
axis = And(0 < space, 0 < minimum, minimum < ideal)
target = If(space - 24 < minimum, minimum, If(space - 24 > ideal, ideal, space - 24))
launch = If(space < target, space, target)
prove("model.window_fits_display", axis, And(launch <= space, launch <= ideal, launch > 0))
prove("model.window_preserves_minimum", And(axis, space >= minimum), launch >= minimum)
prove("model.window_ideal_when_room", And(axis, space >= ideal + 24), launch == ideal)
witness("previous.age_floor_disagrees_with_verification", age > limit, age / 1_000_000_000 <= 90)
witness("previous.pending_check_retains_a_positive_badge", egress, certified, Bool("checking"))
witness("previous.wrap_can_reuse_generation",g==m,old==0,(g+1)%(m+1)==old)
witness("previous.telemetry_after_block",p==blocked,op==sample,Not(late),p!=idle,p!=stopping)
witness("previous.reject_before_removing_revoked",capacity,prev==1000,removed==1,added==1,prev+added>1000,after<=1000)
witness("previous.first_match_when_endpoint_duplicated",matching,n0==1,n1==2,full0==1,full1==2,Not(inherited))
witness("previous.unconditional_stop_after_owner_change",peer==sent,peer==1,owner==2,child==expected,child==4,file_ok,Not(stop))
witness("invalid_claim.single_responding_site_implies_certified",egress,usable,pin==1,a==1,b==0,global_mode,age==0,Not(certified))
print(json.dumps({"rust_input_rows": {k:len(v) for k,v in facts.items()}, "proved":proved, "witnesses":witnesses},indent=2))
