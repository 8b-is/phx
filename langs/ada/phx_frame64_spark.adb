pragma SPARK_Mode (On);

package body Phx_Frame64_Spark is

   function Trit_Nand (A, B : Trit_Val) return Trit_Val is
      M : constant Trit_Val := (if A < B then A else B);
   begin
      return -M;
   end Trit_Nand;

   function Pack5_Base243 (T : Trit5_Array) return Base243_Byte is
      D0 : constant Unsigned_8 := Unsigned_8 (T (0) + 1);
      D1 : constant Unsigned_8 := Unsigned_8 (T (1) + 1);
      D2 : constant Unsigned_8 := Unsigned_8 (T (2) + 1);
      D3 : constant Unsigned_8 := Unsigned_8 (T (3) + 1);
      D4 : constant Unsigned_8 := Unsigned_8 (T (4) + 1);
   begin
      return D0 + 3 * D1 + 9 * D2 + 27 * D3 + 81 * D4;
   end Pack5_Base243;

   function Unpack5_Base243 (B : Base243_Byte) return Trit5_Array is
      V : Unsigned_8 := B;
      R : Trit5_Array;
   begin
      for I in 0 .. 4 loop
         R (I) := Integer (V mod 3) - 1;
         V := V / 3;
      end loop;
      return R;
   end Unpack5_Base243;

   function Compute_Seal_0x62 (P : Prefix56_Array) return Unsigned_64 is
      Acc : Unsigned_64 := Phx_Seal_Init;
      W   : Unsigned_64;
      Off : Natural;
   begin
      for I in 0 .. 6 loop
         Off := I * 8;
         W := Unsigned_64 (P (Off))
           or Shift_Left (Unsigned_64 (P (Off + 1)), 8)
           or Shift_Left (Unsigned_64 (P (Off + 2)), 16)
           or Shift_Left (Unsigned_64 (P (Off + 3)), 24)
           or Shift_Left (Unsigned_64 (P (Off + 4)), 32)
           or Shift_Left (Unsigned_64 (P (Off + 5)), 40)
           or Shift_Left (Unsigned_64 (P (Off + 6)), 48)
           or Shift_Left (Unsigned_64 (P (Off + 7)), 56);
         Acc := (Acc xor W) * Phx_Golden_Mul;
         Acc := Rotate_Left (Acc, 13) xor Shift_Right (Acc, 7);
      end loop;
      return (Acc and 16#00FF_FFFF_FFFF_FFFF#) or 16#6200_0000_0000_0000#;
   end Compute_Seal_0x62;

   function Gcd_Pos (A, B : Positive) return Positive is
      X : Natural := A;
      Y : Natural := B;
      R : Natural;
   begin
      while Y /= 0 loop
         pragma Loop_Variant (Decreases => Y);
         R := X mod Y;
         X := Y;
         Y := R;
      end loop;
      if X = 0 then
         return 1;
      else
         return X;
      end if;
   end Gcd_Pos;

   function Encode_Frame64
     (Op         : Unsigned_8;
      Lens       : Unsigned_8;
      Depth      : Unsigned_8;
      Scale_P    : Unsigned_8;
      Scale_Q    : Scale_Den;
      Subject_Id : Unsigned_32;
      Parent_Cap : Unsigned_32;
      Trits      : Trit200_Array) return Frame64_Array
   is
      P    : Prefix56_Array := (others => 0);
      F    : Frame64_Array := (others => 0);
      G    : Positive;
      RP   : Unsigned_8;
      RQ   : Unsigned_8;
      Seal : Unsigned_64;
      T5   : Trit5_Array;
      Base : Natural;
   begin
      if Scale_P > 0 then
         G := Gcd_Pos (Positive (Scale_P), Positive (Scale_Q));
         RP := Unsigned_8 (Natural (Scale_P) / G);
         RQ := Unsigned_8 (Natural (Scale_Q) / G);
      else
         RP := 0;
         RQ := 1;
      end if;

      P (0) := 16#50#;
      P (1) := 16#48#;
      P (2) := 16#58#;
      P (3) := 16#62#;
      P (4) := 16#20# or (Op and 16#1F#);
      P (5) := Shift_Left (Lens and 16#0F#, 4) or (Depth and 16#0F#);
      P (6) := RP;
      P (7) := RQ;

      P (8)  := Unsigned_8 (Subject_Id and 16#FF#);
      P (9)  := Unsigned_8 (Shift_Right (Subject_Id, 8) and 16#FF#);
      P (10) := Unsigned_8 (Shift_Right (Subject_Id, 16) and 16#FF#);
      P (11) := Unsigned_8 (Shift_Right (Subject_Id, 24) and 16#FF#);

      P (12) := Unsigned_8 (Parent_Cap and 16#FF#);
      P (13) := Unsigned_8 (Shift_Right (Parent_Cap, 8) and 16#FF#);
      P (14) := Unsigned_8 (Shift_Right (Parent_Cap, 16) and 16#FF#);
      P (15) := Unsigned_8 (Shift_Right (Parent_Cap, 24) and 16#FF#);

      for B in 0 .. 39 loop
         pragma Loop_Invariant (P (0) = 16#50# and then P (3) = 16#62#);
         Base := B * 5;
         T5 := (Trits (Base), Trits (Base + 1), Trits (Base + 2),
                Trits (Base + 3), Trits (Base + 4));
         P (16 + B) := Pack5_Base243 (T5);
      end loop;

      Seal := Compute_Seal_0x62 (P);
      for I in 0 .. 55 loop
         F (I) := P (I);
         pragma Loop_Invariant (for all J in 0 .. I => F (J) = P (J));
      end loop;
      for K in 0 .. 7 loop
         F (56 + K) := Unsigned_8 (Shift_Right (Seal, K * 8) and 16#FF#);
      end loop;
      return F;
   end Encode_Frame64;

   function Contract_Dot200 (A, B : Frame64_Array) return Integer is
      Acc : Integer := 0;
      TA  : Trit5_Array;
      TB  : Trit5_Array;
   begin
      for I in 0 .. 39 loop
         pragma Loop_Invariant (Acc in -(I * 5) .. (I * 5));
         TA := Unpack5_Base243 (A (16 + I));
         TB := Unpack5_Base243 (B (16 + I));
         for J in 0 .. 4 loop
            pragma Loop_Invariant (Acc in -(I * 5 + J) .. (I * 5 + J));
            if TB (J) > 0 then
               Acc := Acc + TA (J);
            elsif TB (J) < 0 then
               Acc := Acc - TA (J);
            end if;
         end loop;
      end loop;
      return Acc;
   end Contract_Dot200;

end Phx_Frame64_Spark;
