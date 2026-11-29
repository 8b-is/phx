with Ada.Text_IO; use Ada.Text_IO;
with Interfaces;  use Interfaces;
with Phx_Frame64_Spark; use Phx_Frame64_Spark;

procedure Phx_Verify_Main is
   Hex_Digits : constant String := "0123456789abcdef";

   function Frame_To_Hex (F : Frame64_Array) return String is
      S : String (1 .. 128);
   begin
      for I in 0 .. 63 loop
         S (I * 2 + 1) := Hex_Digits (Natural (Shift_Right (F (I), 4)) + 1);
         S (I * 2 + 2) := Hex_Digits (Natural (F (I) and 16#0F#) + 1);
      end loop;
      return S;
   end Frame_To_Hex;

   function U64_To_Hex (V : Unsigned_64) return String is
      S : String (1 .. 16);
   begin
      for I in 0 .. 15 loop
         S (I + 1) := Hex_Digits (Natural (Shift_Right (V, (15 - I) * 4) and 16#0F#) + 1);
      end loop;
      return S;
   end U64_To_Hex;

   function Read_Seal (F : Frame64_Array) return Unsigned_64 is
      V : Unsigned_64 := 0;
   begin
      for K in 0 .. 7 loop
         V := V or Shift_Left (Unsigned_64 (F (56 + K)), K * 8);
      end loop;
      return V;
   end Read_Seal;

   Pat_A : constant array (0 .. 9) of Trit_Val := (1, -1, 0, 1, 1, -1, 0, 1, -1, 1);
   Pat_B : constant array (0 .. 9) of Trit_Val := (1, 1, 0, 1, -1, -1, 1, 1, 0, 1);
   TA    : Trit200_Array;
   TB    : Trit200_Array;
   FA    : Frame64_Array;
   FB    : Frame64_Array;
   Dot   : Integer;
   Raw_N : Positive;
   Raw_D : Positive;
   G     : Positive;
   Num   : Positive;
   Den   : Positive;
begin
   for I in 0 .. 199 loop
      TA (I) := Pat_A (I mod 10);
      TB (I) := Pat_B (I mod 10);
   end loop;

   FA := Encode_Frame64 (1, 5, 3, 7, 8, 16#5048_5831#, 16#0000_0062#, TA);
   FB := Encode_Frame64 (3, 7, 4, 3, 5, 16#5048_5832#, 16#5048_5831#, TB);
   Dot := Contract_Dot200 (FA, FB);

   Raw_N := Positive (Dot) * 7 * 3;
   Raw_D := 8 * 5;
   G     := Gcd_Pos (Raw_N, Raw_D);
   Num   := Raw_N / G;
   Den   := Raw_D / G;

   Put_Line
     ("{""lane"":""ada_2022_spark"",""frame_a_hex"":""" & Frame_To_Hex (FA) &
      """,""frame_b_hex"":""" & Frame_To_Hex (FB) &
      """,""seal_a_hex"":""" & U64_To_Hex (Read_Seal (FA)) &
      """,""seal_b_hex"":""" & U64_To_Hex (Read_Seal (FB)) &
      """,""dot200"":" & Integer'Image (Dot) &
      ",""ratio_num"":" & Integer'Image (Num) &
      ",""ratio_den"":" & Integer'Image (Den) &
      ",""fp_ops"":0,""ok"":true}");
end Phx_Verify_Main;
