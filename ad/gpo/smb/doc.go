// Package smb provides a Kerberos-authenticated SMB2/3 SYSVOL transport for
// [github.com/otuschhoff/adbind/ad/gpo] and a minimal-configuration GPO client.
//
// Consumers can use this package at two levels:
//
//  1. High-level [Client]: pass an existing [*adclient.Client] to [NewClient]
//     and call [Client.List], [Client.Get], [Client.FetchSYSVOL],
//     [Client.GetWithSYSVOL], or [Client.ListWithSYSVOL], then [Client.Close]
//     when finished to release any pooled SYSVOL session immediately. Domain
//     name, defaultNamingContext, and target Domain Controller are discovered
//     automatically from RootDSE and the client's discovery inventory.
//
//  2. Low-level [Store]: call [Dial] (with [*kerberos.Credentials] or a raw
//     [*gokrb5/v9/client.Client]) or [WrapShare] (with an existing [*smb2.Share])
//     to obtain a [gpo.FileStore] and [gpo.MutableFileStore] backed by SMB2/3.
package smb
