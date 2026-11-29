-- ============================================================================
-- PHX (`Phx_Frame64_Spark`) — Ada 2022 / SPARK Formally Contracted Specification
-- Zero-Float (`FP_OPS = 0`) · Base-243 Bijection · Gate-0x62 Seal Invariant
-- ============================================================================
pragma SPARK_Mode (On);

with Interfaces; use Interfaces;

package Phx_Frame64_Spark is

   subtype Trit_Val is Integer range -1 .. 1;
   subtype Base243_Byte is Unsigned_8 range 0 .. 242;
   subtype Scale_Den is Unsigned_8 range 1 .. 255;

   type Trit5_Array is array (0 .. 4) of Trit_Val;
   type Trit200_Array is array (0 .. 199) of Trit_Val;
   type Prefix56_Array is array (0 .. 55) of Unsigned_8;
   type Frame64_Array is array (0 .. 63) of Unsigned_8;

   Phx_Seal_Init  : constant Unsigned_64 := 16#6262_6262_6262_6262#;
   Phx_Golden_Mul : constant Unsigned_64 := 16#9E37_79B9_7F4A_7C15#;
   Phx_Seal_Byte  : constant Unsigned_8  := 16#62#;

   function Trit_Nand (A, B : Trit_Val) return Trit_Val
     with Post => Trit_Nand'Result in -1 .. 1;

   function Pack5_Base243 (T : Trit5_Array) return Base243_Byte
     with Post => Pack5_Base243'Result <= 242;

   function Unpack5_Base243 (B : Base243_Byte) return Trit5_Array;

   function Compute_Seal_0x62 (P : Prefix56_Array) return Unsigned_64
     with Post => Shift_Right (Compute_Seal_0x62'Result, 56) = 16#62#;

   function Encode_Frame64
     (Op         : Unsigned_8;
      Lens       : Unsigned_8;
      Depth      : Unsigned_8;
      Scale_P    : Unsigned_8;
      Scale_Q    : Scale_Den;
      Subject_Id : Unsigned_32;
      Parent_Cap : Unsigned_32;
      Trits      : Trit200_Array) return Frame64_Array
     with Pre  => Op <= 31 and then Lens <= 15 and then Depth <= 15,
          Post => Encode_Frame64'Result (0) = 16#50#
                  and then Encode_Frame64'Result (3) = 16#62#
                  and then Encode_Frame64'Result (63) = 16#62#;

   function Contract_Dot200 (A, B : Frame64_Array) return Integer
     with Pre  => (for all I in 16 .. 55 => A (I) <= 242 and then B (I) <= 242),
          Post => Contract_Dot200'Result in -200 .. 200;

   function Gcd_Pos (A, B : Positive) return Positive
     with Post => Gcd_Pos'Result >= 1;

end Phx_Frame64_Spark;
