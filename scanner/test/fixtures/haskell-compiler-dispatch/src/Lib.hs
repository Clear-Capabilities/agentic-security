module Lib (shellOut, fromHandle) where

import GHC.IO.Handle.Text (hGetLine)
import Import
import System.IO (Handle)

shellOut :: String -> IO ()
shellOut c = callCommand c

fromHandle :: Handle -> IO ()
fromHandle h = do
  l <- hGetLine h
  callCommand l
