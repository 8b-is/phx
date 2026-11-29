\ ============================================================================
\ PHX — Forth Condensed Inner-Speech Bytecode (Concatenative RPN Stack Words)
\ Mirrors Pāṇini sūtra + agglutinative postfix chains (< 4 KiB core, 0 floats)
\ ============================================================================

108 CONSTANT MALA-LIMIT
243 CONSTANT SENTINEL-MA
244 CONSTANT SENTINEL-YIELD
251 CONSTANT SENTINEL-UNBOUND-POO

\ Strong Kleene Ternary NAND: ( t1 t2 -- -min(t1,t2) )
: TNAND ( t1 t2 -- t3 )
  MIN NEGATE ;

\ Constitutional Gate: PRINTABLE = HELD AND READ -> NAND == 0
: GATE-OPEN? ( held read -- flag )
  AND INVERT 0= ;

\ Pack 5 balanced trits {-1, 0, +1} into Base-243 byte (0..242)
: PACK5-BASE243 ( t0 t1 t2 t3 t4 -- byte )
  1+ 81 * >R
  1+ 27 * R> + >R
  1+  9 * R> + >R
  1+  3 * R> + >R
  1+      R> + ;

\ Bounded 108-mala step: ( step -- step' continue? )
: MALA-STEP ( n -- n' flag )
  1+ DUP MALA-LIMIT < ;

\ TwoHeats regime trit: ( tummo water -- trit )
: TWO-HEATS-TRIT ( t w -- trit )
  2DUP > IF 2DROP  1 EXIT THEN
       < IF       -1 EXIT THEN
                   0 ;
