package domain

import (
	"fmt"

	"github.com/otuschhoff/adbind/pkg/ldapattr"
)

func (d *Domain) GetNetbiosName() (string, error) {
	client := d.pickClient()
	if client == nil {
		return "", fmt.Errorf("no LDAP DC connection available for domain %s", d.dnsDomain)
	}
	return client.GetNetbiosName()
}

func (d *Domain) GetDomainSID() (string, error) {
	client := d.pickClient()
	if client == nil {
		return "", fmt.Errorf("no LDAP DC connection available for domain %s", d.dnsDomain)
	}
	return client.GetDomainSID()
}

func (d *Domain) ListUsers() ([]*ldapattr.UserInfo, error) {
	client := d.pickClient()
	if client == nil {
		return nil, fmt.Errorf("no LDAP DC connection available for domain %s", d.dnsDomain)
	}
	return client.ListUsers()
}

func (d *Domain) ListGroups() ([]*ldapattr.GroupInfo, error) {
	client := d.pickClient()
	if client == nil {
		return nil, fmt.Errorf("no LDAP DC connection available for domain %s", d.dnsDomain)
	}
	return client.ListGroups()
}

func (d *Domain) GetUserByUID(uid uint32) (*ldapattr.UserInfo, error) {
	client := d.pickClient()
	if client == nil {
		return nil, fmt.Errorf("no LDAP DC connection available for domain %s", d.dnsDomain)
	}
	user, err := client.GetUserByUID(uid)
	if err != nil {
		return nil, err
	}
	if user != nil && user.DN != "" {
		d.idx.set(idxUserSAMPrefix, user.Username, user.DN)
		d.watchDN(user.DN)
	}
	return user, nil
}

func (d *Domain) GetGroupByGID(gid uint32) (*ldapattr.GroupInfo, error) {
	client := d.pickClient()
	if client == nil {
		return nil, fmt.Errorf("no LDAP DC connection available for domain %s", d.dnsDomain)
	}
	grp, err := client.GetGroupByGID(gid)
	if err != nil {
		return nil, err
	}
	if grp != nil && grp.DN != "" {
		d.idx.set(idxGroupSAMPrefix, grp.Name, grp.DN)
		d.watchDN(grp.DN)
	}
	return grp, nil
}

func (d *Domain) GetUserGroups(username string) ([]uint32, error) {
	client := d.pickClient()
	if client == nil {
		return nil, fmt.Errorf("no LDAP DC connection available for domain %s", d.dnsDomain)
	}
	return client.GetUserGroups(username)
}

func (d *Domain) GetUserBySID(sid string) (*ldapattr.UserInfo, error) {
	client := d.pickClient()
	if client == nil {
		return nil, fmt.Errorf("no LDAP DC connection available for domain %s", d.dnsDomain)
	}
	user, err := client.GetUserBySID(sid)
	if err != nil {
		return nil, err
	}
	if user != nil && user.DN != "" {
		d.idx.set(idxUserSAMPrefix, user.Username, user.DN)
		d.watchDN(user.DN)
	}
	return user, nil
}

func (d *Domain) GetComputerSID(hostname string) (string, error) {
	client := d.pickClient()
	if client == nil {
		return "", fmt.Errorf("no LDAP DC connection available for domain %s", d.dnsDomain)
	}
	return client.GetComputerSID(hostname)
}

func (d *Domain) LookupSID(sid string) (name string, accountType int, err error) {
	client := d.pickClient()
	if client == nil {
		return "", 0, fmt.Errorf("no LDAP DC connection available for domain %s", d.dnsDomain)
	}
	return client.LookupSID(sid)
}

func (d *Domain) LookupName(name string) (sid string, accountType int, err error) {
	client := d.pickClient()
	if client == nil {
		return "", 0, fmt.Errorf("no LDAP DC connection available for domain %s", d.dnsDomain)
	}
	return client.LookupName(name)
}

func (d *Domain) SIDToUID(sid string) (uint32, error) {
	client := d.pickClient()
	if client == nil {
		return 0, fmt.Errorf("no LDAP DC connection available for domain %s", d.dnsDomain)
	}
	return client.SIDToUID(sid)
}

func (d *Domain) SIDToGID(sid string) (uint32, error) {
	client := d.pickClient()
	if client == nil {
		return 0, fmt.Errorf("no LDAP DC connection available for domain %s", d.dnsDomain)
	}
	return client.SIDToGID(sid)
}

func (d *Domain) UIDToSID(uid uint32) (string, error) {
	client := d.pickClient()
	if client == nil {
		return "", fmt.Errorf("no LDAP DC connection available for domain %s", d.dnsDomain)
	}
	return client.UIDToSID(uid)
}

func (d *Domain) GIDToSID(gid uint32) (string, error) {
	client := d.pickClient()
	if client == nil {
		return "", fmt.Errorf("no LDAP DC connection available for domain %s", d.dnsDomain)
	}
	return client.GIDToSID(gid)
}
