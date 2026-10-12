package sspimachine

import "testing"

func TestSSPIUninitializedContextFailsWithoutNativeAcquisition(t *testing.T) {
	for _, operation := range []func(*Client) error{
		func(c *Client) error { _, _, err := c.InitSecContext("ldap/@", nil); return err },
		func(c *Client) error { _, err := c.Wrap([]byte("query")); return err },
		func(c *Client) error { _, err := c.Unwrap([]byte("response")); return err },
		func(c *Client) error { return c.DeleteSecContext() },
	} {
		var client Client
		if err := operation(&client); err == nil {
			t.Fatal("uninitialized SSPI context reported success")
		}
		if err := client.DeleteSecContext(); err == nil {
			t.Fatal("uninitialized disposal hid the credential acquisition error")
		}
	}
}
