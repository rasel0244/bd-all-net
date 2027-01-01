package com.bdallnet.vpn.model

/** In-memory only. SSH and its legacy DNS variant share the same form. */
internal class ProtocolDrafts {
    private val drafts = mutableMapOf<Protocol, Profile>()
    private val Protocol.tab get() = if (usesSsh) Protocol.SSH else this

    fun select(current: Profile, protocol: Protocol): Profile {
        drafts[current.protocol.tab] = current
        return current.selectProtocol(protocol, drafts[protocol.tab])
    }

    fun paste(current: Profile, link: Profile): Profile = select(current, link.protocol).withServer(link)
}
