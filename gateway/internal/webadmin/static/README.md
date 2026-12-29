The web admin's production build goes here (`make webadmin`: `pnpm build` in `web/apps/admin`, then a copy of
`web/apps/admin/dist`), and `go build` embeds it. Only this file is committed; without a build the gateway answers
admin pages with 404 "the web admin is not in this build".
