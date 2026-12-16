module Platform.Posix (runIt) where

import System.Process (callCommand)

runIt :: String -> IO ()
runIt c = callCommand ("echo " ++ c)
