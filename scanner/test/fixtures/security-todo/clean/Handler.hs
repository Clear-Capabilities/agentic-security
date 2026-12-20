module Handler where

import Auth.Token (verifyToken)

-- TODO: Sam. We should revisit this.
listAccounts :: Request -> IO Response
listAccounts = undefined

-- FIXME rename this once the migration lands
checkAuthToken :: Token -> Bool
checkAuthToken = verifyToken
