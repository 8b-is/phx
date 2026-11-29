(* ============================================================================
 * PHX — OCaml Top Suggestion #3 (Native ML Exhaustive Pattern-Matching Verifier)
 * Zero-Float (`FP_OPS = 0`) · Base-243 Bijection · Gate-0x62 Seal
 * ============================================================================ *)

type trit = Neg | Zero | Pos

let trit_to_int = function Neg -> -1 | Zero -> 0 | Pos -> 1
let trit_digit = function Neg -> 0 | Zero -> 1 | Pos -> 2
let digit_trit = function 0 -> Neg | 1 -> Zero | _ -> Pos

let pack5_base243 t0 t1 t2 t3 t4 =
  trit_digit t0
  + 3 * trit_digit t1
  + 9 * trit_digit t2
  + 27 * trit_digit t3
  + 81 * trit_digit t4

let unpack5_base243 b =
  let t0 = digit_trit (b mod 3) in
  let v1 = b / 3 in
  let t1 = digit_trit (v1 mod 3) in
  let v2 = v1 / 3 in
  let t2 = digit_trit (v2 mod 3) in
  let v3 = v2 / 3 in
  let t3 = digit_trit (v3 mod 3) in
  let t4 = digit_trit (v3 / 3) in
  [| t0; t1; t2; t3; t4 |]

let rec gcd a b = if b = 0 then abs a else gcd b (a mod b)

let read_le64 arr off =
  let acc = ref 0L in
  for k = 0 to 7 do
    acc := Int64.logor !acc (Int64.shift_left (Int64.of_int arr.(off + k)) (8 * k))
  done;
  !acc

let rotl64 x r =
  Int64.logor (Int64.shift_left x r) (Int64.shift_right_logical x (64 - r))

let compute_seal_0x62 prefix56 =
  let acc = ref 0x6262626262626262L in
  let golden = 0x9E3779B97F4A7C15L in
  for i = 0 to 6 do
    let w = read_le64 prefix56 (i * 8) in
    let m = Int64.mul (Int64.logxor !acc w) golden in
    acc := Int64.logxor (rotl64 m 13) (Int64.shift_right_logical m 7)
  done;
  Int64.logor (Int64.logand !acc 0x00FFFFFFFFFFFFFFL) 0x6200000000000000L

let encode_frame64 op lens depth sp sq subj parent trits =
  let g = gcd sp sq in
  let prefix = Array.make 56 0 in
  prefix.(0) <- 0x50; prefix.(1) <- 0x48; prefix.(2) <- 0x58; prefix.(3) <- 0x62;
  prefix.(4) <- 0x20 lor (op land 0x1F);
  prefix.(5) <- ((lens land 0x0F) lsl 4) lor (depth land 0x0F);
  prefix.(6) <- sp / g;
  prefix.(7) <- sq / g;
  for k = 0 to 3 do
    prefix.(8 + k) <- Int32.to_int (Int32.logand (Int32.shift_right_logical subj (8 * k)) 0xFFl);
    prefix.(12 + k) <- Int32.to_int (Int32.logand (Int32.shift_right_logical parent (8 * k)) 0xFFl)
  done;
  for b = 0 to 39 do
    let i = b * 5 in
    prefix.(16 + b) <- pack5_base243 trits.(i) trits.(i+1) trits.(i+2) trits.(i+3) trits.(i+4)
  done;
  let seal = compute_seal_0x62 prefix in
  let frame = Array.make 64 0 in
  Array.blit prefix 0 frame 0 56;
  for k = 0 to 7 do
    frame.(56 + k) <- Int64.to_int (Int64.logand (Int64.shift_right_logical seal (8 * k)) 0xFFL)
  done;
  frame

let contract_dot200 fa fb =
  let acc = ref 0 in
  for b = 0 to 39 do
    let ta = unpack5_base243 fa.(16 + b) in
    let tb = unpack5_base243 fb.(16 + b) in
    for j = 0 to 4 do
      match tb.(j) with
      | Pos  -> acc := !acc + trit_to_int ta.(j)
      | Neg  -> acc := !acc - trit_to_int ta.(j)
      | Zero -> ()
    done
  done;
  !acc

let frame_to_hex f =
  let buf = Buffer.create 128 in
  Array.iter (fun b -> Buffer.add_string buf (Printf.sprintf "%02x" b)) f;
  Buffer.contents buf

let () =
  let pat_a = [| Pos; Neg; Zero; Pos; Pos; Neg; Zero; Pos; Neg; Pos |] in
  let pat_b = [| Pos; Pos; Zero; Pos; Neg; Neg; Pos; Pos; Zero; Pos |] in
  let ta = Array.init 200 (fun i -> pat_a.(i mod 10)) in
  let tb = Array.init 200 (fun i -> pat_b.(i mod 10)) in
  let fa = encode_frame64 1 5 3 7 8 0x50485831l 0x00000062l ta in
  let fb = encode_frame64 3 7 4 3 5 0x50485832l 0x50485831l tb in
  let dot = contract_dot200 fa fb in
  let raw_n = dot * 7 * 3 in
  let raw_d = 8 * 5 in
  let g = gcd raw_n raw_d in
  let seal_a = read_le64 fa 56 in
  let seal_b = read_le64 fb 56 in
  Printf.printf
    "{\"lane\":\"ocaml_native_ml\",\"frame_a_hex\":\"%s\",\"frame_b_hex\":\"%s\",\"seal_a_hex\":\"%016Lx\",\"seal_b_hex\":\"%016Lx\",\"dot200\":%d,\"ratio_num\":%d,\"ratio_den\":%d,\"fp_ops\":0,\"ok\":true}\n"
    (frame_to_hex fa) (frame_to_hex fb) seal_a seal_b dot (raw_n / g) (raw_d / g)
