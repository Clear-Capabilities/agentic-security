{-# LANGUAGE CPP #-}
module Main (main) where

#if defined(mingw32_HOST_OS)
import Platform.Windows (runIt)
#else
import Platform.Posix (runIt)
#endif

main :: IO ()
main = do
  cmd <- getLine
  runIt cmd
