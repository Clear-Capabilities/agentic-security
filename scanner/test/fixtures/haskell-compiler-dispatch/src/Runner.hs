module Runner (Runner (..), Shell (..), Echo (..)) where

import System.Process (callCommand)

class Runner a where
  run :: a -> String -> IO ()

data Shell = Shell
data Echo = Echo

instance Runner Shell where
  run _ c = callCommand c

instance Runner Echo where
  run _ c = putStrLn c
