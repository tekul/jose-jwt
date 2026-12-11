{-# LANGUAGE OverloadedStrings, CPP #-}
{-# OPTIONS_GHC -fno-warn-incomplete-uni-patterns #-}

module Tests.JwkSpec where

import Test.Hspec
import Test.HUnit hiding (Test)

import Data.Aeson
import Data.Aeson.Types (parseMaybe)
#if MIN_VERSION_aeson(2,0,0)
import qualified Data.Aeson.Key as Key
import qualified Data.Aeson.KeyMap as KM
#else
import qualified Data.HashMap.Strict as H
#endif
import qualified Data.ByteString as BS
import qualified Data.ByteString.Char8 as B
import Data.List (isInfixOf)
import Data.Text (Text)
import qualified Data.Text.Encoding as TE
import Data.Word (Word64)
import qualified Data.Vector as V
import Crypto.PubKey.ECC.ECDSA
import Crypto.PubKey.ECC.Prim (pointBaseMul)
import Crypto.PubKey.ECC.Types
import Crypto.Random (drgNewTest, withDRG)
import Test.QuickCheck (Gen, choose, counterexample, elements, forAll, frequency, property, (===), (.&&.))

import Jose.Jwt (defJwsHdr, JwsHeader(..), JwtError, KeyId(..))
import Jose.Jwk
import Jose.Jwa
import qualified Jose.Internal.Base64 as B64

spec :: Spec
spec = do
    jwkFile <- runIO (B.readFile "tests/jwks.json")
    let Just (Object keySet) = decodeStrict jwkFile
        Success s = fromJSON (Object keySet) :: Result JwkSet
        Just s'  = decode  (encode s)
        Just s'' = decode' (encode s')
        kss      = keys s'
        k0       = head kss
        k1       = kss !! 1
        k3       = kss !! 3
        k4       = kss !! 4
    describe "JWK encoding and decoding" $ do
        it "decodes and encodes an entire key set successfully" $ do
            let RsaPublicJwk  _ key0Id key0Use    a0   = k0
                RsaPublicJwk  _ key1Id key1Use    _    = k1
                EcPublicJwk   k key2Id key2Use    _ _  = kss !! 2
                EcPublicJwk _ key3Id key3Use  _ _      = k3
                SymmetricJwk _ key4Id Nothing _        = k4
                EcPublicJwk   _ key5Id (Just Enc) _ _  = kss !! 5
                RsaPublicJwk  _ key6Id Nothing    a6   = kss !! 6
                EcPrivateJwk  _ key7Id (Just Enc) _ _  = kss !! 7
                RsaPrivateJwk _ _      Nothing    a8   = kss !! 8
                Ed25519PrivateJwk _ _ key9Id = kss !! 9
                Ed25519PublicJwk _ key10Id = kss !! 10
                Success utcKeyId = fromJSON (String "2015-05-16T18:00:14.259Z")
            length kss @?= 14
            a0      @?= Nothing
            key0Id  @?= Just (KeyId "a0")
            key1Id  @?= Just (KeyId "a1")
            key2Id  @?= Just (KeyId "a2")
            public_curve k @?= getCurveByName SEC_p256r1
            key3Id  @?= Just (KeyId "a3")
            key4Id  @?= Just (KeyId "HMAC key used in JWS A.1 example")
            key5Id  @?= Just (KeyId "1")
            key6Id  @?= Just (UTCKeyId utcKeyId)
            key7Id  @?= Just (KeyId "1")
            key9Id  @?= Just (KeyId "rfc8037SecretKey")
            key10Id  @?= Just (KeyId "rfc8037PublicKey")
            key0Use @?= Just Enc
            key1Use @?= Just Sig
            key2Use @?= Just Sig
            key3Use @?= Just Enc
            a6      @?= Just (Signed RS256)
            a8      @?= Just (Signed RS256)
            isPublic k3 @?= True
            isPublic k4 @?= False
            isPrivate k4 @?= False
        it "shameless Show and Eq coverage boosting" $ do
            s' @?= s''
            assertBool "Different sets aren't equal" (s' /= JwkSet { keys = take 8 kss ++ [k0]})
            assertBool "Show stuff" $ showCov s' && showCov k0 && showCov k3 && showCov Sig
            assertBool "Different keys should be unequal" (k0 /= k1)

    describe "Errors in JWK data" $ do
#if MIN_VERSION_aeson(2,0,0)
        let Just (Array ks) = KM.lookup "keys" keySet
#else
        let Just (Array ks) = H.lookup "keys" keySet
#endif
            Object k0obj = V.head ks
        it "invalid Base64 returns an error" $ do
#if MIN_VERSION_aeson(2,0,0)
            let result = fromJSON (Object $ KM.insert "n" (String "NotBase64**") k0obj) :: Result Jwk
#else
            let result = fromJSON (Object $ H.insert "n" (String "NotBase64**") k0obj) :: Result Jwk
#endif
            case result of
                Error _ -> assertBool "" True
                _       -> assertFailure "Expected an error for invalid base 64"

    describe "JWK Algorithm matching" $ do
        let jwks = keys s
        it "finds one key for RS256 encoding" $ do
            -- Only the RSA Private key
            let jwks' = filter (canEncodeJws RS256) jwks
            length jwks' @?= 1

        it "finds 3 keys for RS256 decoding with no kid" $ do
            -- All RSA keys are valid except for the "enc" one
            let jwks' = filter (canDecodeJws (defJwsHdr {jwsAlg = RS256})) jwks
            length jwks' @?= 3

        it "finds one key for RS256 decoding with kid specified" $ do
            let jwks' = filter (canDecodeJws (defJwsHdr {jwsAlg = RS256, jwsKid = Just (KeyId "a1")})) jwks
            length jwks' @?= 1

        it "finds an RS1_5 key for encoding" $ do
            -- Only key a0 matches. The other 3 RSA keys are signing keys
            let jwks' = filter (canEncodeJwe RSA1_5) jwks
            length jwks' @?= 1

    describe "RSA Key generation" $ do
        let rng = drgNewTest (w, w, w, w, w) where w = 1 :: Word64
            kid = KeyId "mykey"
            ((kPub, kPr), _) = withDRG rng (generateRsaKeyPair 512 kid Sig Nothing)
        it "keys generated with same RNG are equal" $ do
            let ((kPub', kPr'), _) = withDRG rng (generateRsaKeyPair 512 kid Sig Nothing)
            kPub' @?= kPub
            kPr'  @?= kPr
        it "isPublic and isPrivate are correct for RSA keys" $ do
            isPublic kPub @?= True
            isPublic kPr  @?= False
            isPrivate kPr @?= True
        it "keys have supplied ID" $ do
            jwkId kPr  @?= Just kid
            jwkId kPub @?= Just kid
        it "keys have supplied use" $ do
            jwkUse kPr  @?= Just Sig
            jwkUse kPub @?= Just Sig

    describe "EC JWK encoding" $ do
        it "pads x, y and d to the curve's octet length" $ property $
            forAll genEcKey $ \k@(c, _) ->
                ecFieldLengths (ecPrivateJwk k) === Just (replicate 3 (curveOctets c))
        it "round-trips private and public keys" $ property $
            forAll genEcKey $ \k ->
                decode (encode (ecPrivateJwk k)) === Just (ecPrivateJwk k)
                    .&&. decode (encode (ecPublicJwk k)) === Just (ecPublicJwk k)
        it "encodes leading zero bytes in x and d" $
            Just (toJSON (ecPrivateJwk goldenEcKey)) @?= decodeStrict goldenEcJson

#if MIN_VERSION_aeson(2,0,0)
    describe "EC JWK decoding" $
        it "rejects x, y or d one byte off the curve's octet length" $ property $
            forAll genEcKey $ \k@(c, _) -> forAll (elements ["x", "y", "d"]) $ \field grow ->
                let expected = "EC " ++ field ++ " must be " ++ show (curveOctets c) ++ " octets"
                in  case fromJSON (resizeMember field grow (ecPrivateJwk k)) :: Result Jwk of
                        Error msg -> counterexample msg (expected `isInfixOf` msg)
                        Success j -> counterexample ("decoded " ++ show j) False
#endif
  where
    showCov x = showList [x] `seq` showsPrec 1 x `seq` show x `seq` True

-- | EC key pair on a supported curve, mixing full-size and small private scalars.
--
-- Small scalars give a @d@ with leading zero bytes.
genEcKey :: Gen (EcCurve, KeyPair)
genEcKey = do
    (c, name) <- elements [(P_256, SEC_p256r1), (P_384, SEC_p384r1), (P_521, SEC_p521r1)]
    let curve = getCurveByName name
        order = ecc_n (common_curve curve)
    d <- frequency [(3, choose (1, order - 1)), (1, choose (1, 2 ^ (64 :: Int)))]
    pure (c, KeyPair curve (pointBaseMul curve d) d)

ecPrivateJwk :: (EcCurve, KeyPair) -> Jwk
ecPrivateJwk (c, kp) = EcPrivateJwk kp Nothing (Just Sig) Nothing c

ecPublicJwk :: (EcCurve, KeyPair) -> Jwk
ecPublicJwk (c, kp) = EcPublicJwk (toPublicKey kp) Nothing (Just Sig) Nothing c

-- | Octet lengths RFC 7518 requires for EC coordinates and private scalars.
curveOctets :: EcCurve -> Int
curveOctets c = case c of
    P_256 -> 32
    P_384 -> 48
    P_521 -> 66

-- | Decoded byte lengths of a JWK's @x@, @y@ and @d@ members.
ecFieldLengths :: Jwk -> Maybe [Int]
ecFieldLengths jwk = do
    fields <- parseMaybe (withObject "Jwk" (\o -> traverse (o .:) ["x", "y", "d"])) (toJSON jwk)
    traverse fieldLength (fields :: [Text])
  where
    fieldLength = either (const Nothing) (Just . BS.length) . decodeB64

    decodeB64 :: Text -> Either JwtError BS.ByteString
    decodeB64 = B64.decode . TE.encodeUtf8

#if MIN_VERSION_aeson(2,0,0)
-- | JWK JSON with one base64 member a byte longer or shorter than encoded.
resizeMember :: String -> Bool -> Jwk -> Value
resizeMember field grow jwk = case toJSON jwk of
    Object o -> Object (maybe o (\v -> KM.insert key (resize v) o) (KM.lookup key o))
    v        -> v
  where
    key = Key.fromString field
    resize (String t) = case B64.decode (TE.encodeUtf8 t) :: Either JwtError BS.ByteString of
        Right b -> String (TE.decodeUtf8 (B64.encode (change b)))
        Left _  -> String t
    resize v = v
    change b = if grow then BS.snoc b 0 else BS.drop 1 b
#endif

-- | P-256 key whose @x@ and @d@ both start with a zero byte.
goldenEcKey :: (EcCurve, KeyPair)
goldenEcKey = (P_256, KeyPair curve (pointBaseMul curve 379) 379)
  where
    curve = getCurveByName SEC_p256r1

goldenEcJson :: B.ByteString
goldenEcJson = "{\"kty\":\"EC\",\"crv\":\"P-256\",\"use\":\"sig\",\"x\":\"AFVDiUrz0A7X10Cr29dclrBod7eH219w7qeLkKjXwAo\",\"y\":\"u0yFo9jqKe-q-iRAaRLdhNWxTcMr9lbvbGvVil2UP5I\",\"d\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAXs\"}"
