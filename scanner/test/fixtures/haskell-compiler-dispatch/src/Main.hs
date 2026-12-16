module Main (main) where

import Lib (fromHandle, shellOut)
import Runner
import System.IO (stdin)

pick :: () -> Shell
pick _ = Shell

quiet :: () -> Echo
quiet _ = Echo

main :: IO ()
main = do
  cmd <- getLine
  run (pick ()) cmd
  other <- getLine
  run (quiet ()) other
  line <- getLine
  shellOut line
  fromHandle stdin
