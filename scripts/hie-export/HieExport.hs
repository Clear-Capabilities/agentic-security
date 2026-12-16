-- Reads GHC `.hie` files (written by `-fwrite-ide-info`) and prints the facts `build.mjs` turns into an `hie-export/1` document:
-- one JSON object per line. It is an operator tool, run on a project that is already built; it never builds, runs nothing from the
-- project, and reads only the `.hie` files named on its command line.
--
--   {"kind":"file","src":<path the compiler read>,"module":<module>,"fnv":<FNV-1a 64 of that source, hex>,"bytes":<length>}
--   {"kind":"decl","src":..,"name":<occurrence name>,"start":<line>,"end":<line>}         a top-level value binding and its span
--   {"kind":"ref","src":..,"line":..,"col":..,"to":<Module.name>,"toSrc":<file>|null,"toLine":<line>|null}
--                                                                                         a use of an external (module-level) name
--
-- The source hash lets the wrapper refuse a `.hie` file whose source has changed since it was written. Built against GHC 9.4.8's
-- own library (`-package ghc`); the `.hie` format is specific to the GHC version that wrote it.
module Main (main) where

import qualified Data.ByteString as BS
import Data.Bits (xor)
import Data.Char (ord)
import Data.List (foldl')
import qualified Data.Map.Strict as M
import qualified Data.Set as S
import Data.Word (Word64)
import Numeric (showHex)
import System.Environment (getArgs)
import System.IO (hSetEncoding, stdout, utf8)

import GHC.Data.FastString (unpackFS)
import GHC.Iface.Ext.Binary (HieFileResult (..), readHieFile)
import GHC.Iface.Ext.Types
import GHC.Types.Name (Name, isExternalName, nameModule_maybe, nameOccName, nameSrcSpan)
import GHC.Types.Name.Cache (initNameCache)
import GHC.Types.Name.Occurrence (occNameString)
import GHC.Types.SrcLoc
import GHC.Unit.Module (moduleName, moduleNameString)

fnv1a :: BS.ByteString -> Word64
fnv1a = BS.foldl' step 0xcbf29ce484222325
  where step h b = (h `xor` fromIntegral b) * 0x100000001b3

jstr :: String -> String
jstr s = '"' : concatMap esc s ++ "\""
  where
    esc '"' = "\\\""
    esc '\\' = "\\\\"
    esc '\n' = "\\n"
    esc '\r' = "\\r"
    esc '\t' = "\\t"
    esc c | ord c < 0x20 = "\\u" ++ pad (showHex (ord c) "")
          | otherwise = [c]
    pad h = replicate (4 - length h) '0' ++ h

obj :: [(String, String)] -> String
obj kvs = "{" ++ go kvs ++ "}"
  where go [] = ""
        go [(k, v)] = jstr k ++ ":" ++ v
        go ((k, v) : r) = jstr k ++ ":" ++ v ++ "," ++ go r

allNodes :: HieAST a -> [HieAST a]
allNodes n = n : concatMap allNodes (nodeChildren n)

identsOf :: HieAST a -> [(Identifier, IdentifierDetails a)]
identsOf n = concatMap (M.toList . nodeIdentifiers) (M.elems (getSourcedNodeInfo (sourcedNodeInfo n)))

qualified :: Name -> Maybe String
qualified nm = case nameModule_maybe nm of
  Just m | isExternalName nm -> Just (moduleNameString (moduleName m) ++ "." ++ occNameString (nameOccName nm))
  _ -> Nothing

defSite :: Name -> (String, String)
defSite nm = case nameSrcSpan nm of
  RealSrcSpan rs _ -> (jstr (unpackFS (srcSpanFile rs)), show (srcSpanStartLine rs))
  _ -> ("null", "null")

oneFile :: FilePath -> IO ()
oneFile hiePath = do
  nc <- initNameCache 'h' []
  res <- readHieFile nc hiePath
  let hf = hie_file_result res
      src = hie_hs_file hf
      modu = moduleNameString (moduleName (hie_module hf))
      bytes = hie_hs_src hf
  putStrLn $ obj [("kind", jstr "file"), ("src", jstr src), ("module", jstr modu), ("fnv", jstr (showHex (fnv1a bytes) "")), ("bytes", show (BS.length bytes))]
  let nodes = concatMap allNodes (M.elems (getAsts (hie_asts hf)))
  -- top-level value bindings with the span of the whole binding
  let decls = S.toList $ S.fromList
        [ (occNameString (nameOccName nm), srcSpanStartLine sp, srcSpanEndLine sp)
        | n <- nodes, (Right nm, d) <- identsOf n, ValBind _ ModuleScope (Just sp) <- S.toList (identInfo d) ]
  mapM_ (\(nm, s, e) -> putStrLn $ obj [("kind", jstr "decl"), ("src", jstr src), ("name", jstr nm), ("start", show s), ("end", show e)]) decls
  -- uses of module-level names
  let refs = S.toList $ S.fromList
        [ (srcSpanStartLine (nodeSpan n), srcSpanStartCol (nodeSpan n), q, defSite nm)
        | n <- nodes, (Right nm, d) <- identsOf n, Use `S.member` identInfo d, Just q <- [qualified nm] ]
  mapM_ (\(l, c, q, (tf, tl)) -> putStrLn $ obj [("kind", jstr "ref"), ("src", jstr src), ("line", show l), ("col", show c), ("to", jstr q), ("toSrc", tf), ("toLine", tl)]) refs

main :: IO ()
main = do
  hSetEncoding stdout utf8
  getArgs >>= mapM_ oneFile
