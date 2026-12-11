package apply

import (
	"runtime"

	"github.com/bbusse/provisioner/internal/machinefile"
)

// FreeBSD takes what a machine file holds without systemd behind it: the
// hostname, the timezone, users with their keys, password and shell, the
// k8s files and the roles that have an rc.d service. Tests swap it
var freeBSD = runtime.GOOS == "freebsd"

// rcRoles are the rc.d services a role enables on FreeBSD
var rcRoles = map[string]string{"k8s-master": "bsd8"}

// systemdParts are the parts of c that only a systemd host carries out
func systemdParts(c *machinefile.Config, imageUser string) []string {
	var parts []string
	add := func(what string, when bool) {
		if when {
			parts = append(parts, what)
		}
	}
	add("system.user", c.User != "" && c.User != imageUser)
	add("wg", c.WGNetdev != nil)
	s, u := c.SystemUnits, c.UserUnits
	add("systemd units", len(s.Files)+len(s.Enable)+len(s.Start)+len(s.Network)+len(u.Files)+len(u.Enable)+len(u.Start)+len(u.Network) > 0)
	for _, u := range c.Users {
		add("users."+u.Name+".env", len(u.Env) > 0)
		add("users."+u.Name+".git-clone", len(u.GitClone) > 0)
		add("users."+u.Name+".systemd", len(u.Systemd.Files)+len(u.Systemd.Enable) > 0)
	}
	return parts
}

func (a *Applier) freeBSDRoles(roles []string) {
	for _, role := range roles {
		svc, ok := rcRoles[role]
		switch {
		case !ok:
			a.fail("FreeBSD has no role %s", role)
		case a.run("sysrc", svc+"_enable=YES") && (a.quiet("service", svc, "status") || a.run("service", svc, "start")):
			a.say("role %s, %s runs", role, svc)
		default:
			a.fail("could not enable role %s", role)
		}
	}
}
