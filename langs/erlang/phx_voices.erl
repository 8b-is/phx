%%% ============================================================================
%%% PHX — Erlang / BEAM Multi-Voice Dialogic Inner-Speech Actor Prototype
%%% Mirrors Fernyhough's dialogic inner voices + 108-mala bound + .oOo. Poo .oOo.
%%% Zero shared mutable state · Native hot-swap safe-point (`yield_hotswap`)
%%% ============================================================================
-module(phx_voices).
-export([start_voice/2, think_step/2, tnand/2, gate_open/2, two_heats_ratio/2]).

-define(MALA_LIMIT, 108).

%% Strong Kleene Ternary NAND: -min(L, R)
tnand(L, R) when L =< R -> -L;
tnand(_L, R) -> -R.

%% Constitutional Gate: PRINTABLE = HELD andalso READ (NAND == false)
gate_open(Held, Read) -> not (not (Held andalso Read)).

gcd(A, 0) -> abs(A);
gcd(A, B) -> gcd(B, A rem B).

%% Exact reduced rational TwoHeats ratio (1 + Tummo) / (1 + Water)
two_heats_ratio(Tummo, Water) ->
    P = (Tummo band 15) + 1,
    Q = (Water band 15) + 1,
    G = gcd(P, Q),
    {P div G, Q div G}.

start_voice(VoiceName, TwoHeats) ->
    spawn(fun() -> loop(VoiceName, TwoHeats, 0) end).

think_step(Pid, Msg) ->
    Pid ! {step, self(), Msg},
    receive Resp -> Resp after 1000 -> {error, timeout} end.

loop(Voice, Heats, Mala) ->
    receive
        {step, From, unbound_poo} ->
            %% .oOo. Poo .oOo. (Sentinel 251): dissolve rigid -1 lock -> Ma (0)
            From ! {ok, Voice, unbound_reset_to_ma, 0},
            loop(Voice, Heats, 0);
        {step, From, _Thought} when Mala + 1 >= ?MALA_LIMIT ->
            %% "The loop has an exit (mod 108)"
            From ! {yield_exit, Voice, mala_bound_reached, ?MALA_LIMIT},
            loop(Voice, Heats, 0);
        {step, From, {trit_nand, A, B}} ->
            From ! {ok, Voice, tnand(A, B), Mala + 1},
            loop(Voice, Heats, Mala + 1);
        stop ->
            ok
    end.
