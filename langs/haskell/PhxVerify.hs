-- ============================================================================
-- PHX — Haskell Top Suggestion #2 (Algebraic Trit IR, Data.Ratio & Pāṇinian Sandhi)
-- Zero-Float (`FP_OPS = 0`) · Exact `Ratio Integer` · Gate-0x62 Seal
-- ============================================================================
module Main where

import Data.Bits
import Data.Ratio
import Data.Word
import Numeric (showHex)

data Trit = Neg | Zero | Pos deriving (Eq, Ord, Show)

tritToInt :: Trit -> Int
tritToInt Neg  = -1
tritToInt Zero = 0
tritToInt Pos  = 1

tritDigit :: Trit -> Word8
tritDigit Neg  = 0
tritDigit Zero = 1
tritDigit Pos  = 2

digitTrit :: Word8 -> Trit
digitTrit 0 = Neg
digitTrit 1 = Zero
digitTrit _ = Pos

pack5Base243 :: [Trit] -> Word8
pack5Base243 [t0, t1, t2, t3, t4] =
    tritDigit t0
  + 3  * tritDigit t1
  + 9  * tritDigit t2
  + 27 * tritDigit t3
  + 81 * tritDigit t4
pack5Base243 _ = error "pack5Base243 requires exactly 5 trits"

unpack5Base243 :: Word8 -> [Trit]
unpack5Base243 b = go 5 b
  where
    go 0 _ = []
    go k v = digitTrit (v `mod` 3) : go (k - 1) (v `div` 3)

chunksOf :: Int -> [a] -> [[a]]
chunksOf _ [] = []
chunksOf n xs = take n xs : chunksOf n (drop n xs)

readLe64 :: [Word8] -> Word64
readLe64 bs = foldr (\(k, b) acc -> acc .|. (fromIntegral b `shiftL` (8 * k))) 0 (zip [0..7] bs)

writeLe32 :: Word32 -> [Word8]
writeLe32 w = [fromIntegral ((w `shiftR` (8 * k)) .&. 0xFF) | k <- [0..3]]

writeLe64 :: Word64 -> [Word8]
writeLe64 w = [fromIntegral ((w `shiftR` (8 * k)) .&. 0xFF) | k <- [0..7]]

computeSeal0x62 :: [Word8] -> Word64
computeSeal0x62 prefix56 =
    let step acc w =
            let m = (acc `xor` w) * 0x9E3779B97F4A7C15
            in rotateL m 13 `xor` shiftR m 7
        finalAcc = foldl step 0x6262626262626262 (map readLe64 (chunksOf 8 prefix56))
    in (finalAcc .&. 0x00FFFFFFFFFFFFFF) .|. 0x6200000000000000

encodeFrame64 :: Word8 -> Word8 -> Word8 -> Word8 -> Word8 -> Word32 -> Word32 -> [Trit] -> [Word8]
encodeFrame64 op lens depth sp sq subj parent trits =
    let g  = gcd (fromIntegral sp :: Int) (fromIntegral sq :: Int)
        rp = fromIntegral (fromIntegral sp `div` g)
        rq = fromIntegral (fromIntegral sq `div` g)
        hdr = [0x50, 0x48, 0x58, 0x62, 0x20 .|. (op .&. 0x1F), ((lens .&. 0x0F) `shiftL` 4) .|. (depth .&. 0x0F), rp, rq]
              ++ writeLe32 subj ++ writeLe32 parent
        payload = map pack5Base243 (chunksOf 5 trits)
        prefix56 = hdr ++ payload
        seal = computeSeal0x62 prefix56
    in prefix56 ++ writeLe64 seal

sandhiDot200 :: [Word8] -> [Word8] -> Int
sandhiDot200 fa fb =
    let ta = concatMap unpack5Base243 (take 40 (drop 16 fa))
        tb = concatMap unpack5Base243 (take 40 (drop 16 fb))
        mulT a Pos  = tritToInt a
        mulT a Neg  = negate (tritToInt a)
        mulT _ Zero = 0
    in sum (zipWith mulT ta tb)

byteHex :: Word8 -> String
byteHex b =
    let s = showHex b ""
    in if length s == 1 then '0' : s else s

u64Hex :: Word64 -> String
u64Hex w =
    let s = showHex w ""
    in replicate (16 - length s) '0' ++ s

main :: IO ()
main = do
    let patA = [Pos, Neg, Zero, Pos, Pos, Neg, Zero, Pos, Neg, Pos]
        patB = [Pos, Pos, Zero, Pos, Neg, Neg, Pos, Pos, Zero, Pos]
        ta = take 200 (cycle patA)
        tb = take 200 (cycle patB)
        fa = encodeFrame64 1 5 3 7 8 0x50485831 0x00000062 ta
        fb = encodeFrame64 3 7 4 3 5 0x50485832 0x50485831 tb
        dot = sandhiDot200 fa fb
        exactR :: Rational
        exactR = (fromIntegral dot % 1) * (7 % 8) * (3 % 5)
        sealA = readLe64 (drop 56 fa)
        sealB = readLe64 (drop 56 fb)
    putStrLn $
        "{\"lane\":\"haskell_algebraic_ratio\""
        ++ ",\"frame_a_hex\":\"" ++ concatMap byteHex fa ++ "\""
        ++ ",\"frame_b_hex\":\"" ++ concatMap byteHex fb ++ "\""
        ++ ",\"seal_a_hex\":\"" ++ u64Hex sealA ++ "\""
        ++ ",\"seal_b_hex\":\"" ++ u64Hex sealB ++ "\""
        ++ ",\"dot200\":" ++ show dot
        ++ ",\"ratio_num\":" ++ show (numerator exactR)
        ++ ",\"ratio_den\":" ++ show (denominator exactR)
        ++ ",\"fp_ops\":0,\"ok\":true}"
