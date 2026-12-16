module Platform.Windows (runIt) where

import System.Process (callCommand)

runIt :: String -> IO ()
runIt _ = callCommand "echo fixed"
