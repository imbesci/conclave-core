# Platform tools: agents that can use Conclave for you

**Status:** Draft · **Date:** 2026-12-28 · **Owner:** Kevin

## Problem
Conclave's agents can search data, build calculators and draw diagrams, but almost only inside the room they are in. They can't find what a person did in another room, say what is waiting for them, set up a review grid, or carry work into a new session. People do that by hand, copying between rooms. An agent that can do it for them is useful, and also a new way to leak one room's content into another, so the limits matter as much as the tools.

## Goal & success criteria
A person can ask an agent to do everyday, non-admin work in Conclave, and it can never do more than that person could.
- All seven tools below work from a chat, each with a test for what it must refuse.
- No action that starts a run, or that other people can see, happens without the person confirming exactly that action.
- In shared rooms, nothing reaches a room that any reader of it isn't allowed to read (checked by tests).

## Users & primary flow
For anyone who chats with an agent. Example, in a private session:
1. "Find the Falcon model and set up a grid asking these 12 questions of the contracts in that room."
2. The agent searches the person's rooms and links what it found.
3. It proposes the grid. A card shows the room, who can see it, the files, the questions and the number of answers to be worked out.
4. The person confirms. The grid is created under their name, marked as made by an agent, and linked in the chat.

## Scope
- **Must (v1):** Find my work, What needs me, Start a session, Create in another room, Create a review grid, Save as a draft skill or workflow, Post or hand off. The confirmation card, limits, audit and off switch they rely on.
- **Should (later):** a public MCP connection for various internal systems (backlog). See R16.
- **Out of scope:** admin and settings; roles and permissions; adding or removing people; creating rooms with other members; deciding approvals or answering agent questions; deleting anything; changing who can see something; turning a skill or workflow on.

## Requirements
| ID | Requirement | Acceptance criteria | Priority |
|----|-------------|---------------------|----------|
| R1 | **Find my work** searches messages, answers, files, calculators and notes across the person's rooms | From a private session, returns only what that person's own search would return, with links | Must |
| R2 | **What needs me** lists waiting approvals and questions, mentions and finished runs | Matches the person's own inbox and brief. Offers no way to decide or answer. Private sessions only | Must |
| R3 | **Start a session** opens a private session with a brief and starts an agent in it | Always asks first; the card shows the full brief. On confirming, a link appears in the chat | Must |
| R4 | **Create in another room** puts a calculator or diagram in a room the person belongs to, as a copy of a saved one | Card names the room and who can see it, and links to the item. Refused if the person couldn't create it there themselves | Must |
| R5 | **Create a review grid** in the current room or another of theirs | Card shows files, questions and files × questions. Exactly those files are used, also when more are uploaded before the person confirms. Existing grid limits apply | Must |
| R6 | **Save as a skill or workflow** saves a personal draft | Saved turned off. Only the person can turn it on, on its own page | Must |
| R7 | **Post or hand off** posts an agent's answer to another of the person's rooms | Card shows the exact text, room and audience. Existing sharing, checking and release rules still apply: where answers have to be checked, only a checked answer can be posted, not a new text | Must |
| R8 | The person is taken from the run, never from the tool's input | A call naming somebody else has no effect on whose access is used. Runs without a person behind them can't use these tools | Must |
| R9 | Access is checked again when the action happens, not only when it is proposed | Someone removed from a room between proposal and confirmation gets a refusal | Must |
| R10 | In a room with others, Find my work returns only what everyone there may read, and always offers a private search | The reply is the same whether or not hidden matches exist | Must |
| R11 | What a run has read limits where it may write | Creating, posting or starting a session with content that readers of the target may not see is refused, without naming the source. A new session's brief carries the same restrictions | Must |
| R12 | A confirmation covers one exact action, given by the person the run works for | Changed content needs a new card. Nobody else can confirm in their place. No answer means nothing happens | Must |
| R13 | A card is addressed to one person and belongs to the place it was raised in | It appears in the session or room where the agent asked, and in that person's own inbox, nowhere else. Raised in a private session: only that person sees it. Raised in a shared room about that room only: everyone there who may read it sees it, and only the named person can confirm. Raised in a shared room about anywhere else: others see only that a confirmation is waiting for that person, without the action, the place or the content | Must |
| R17 | **Escalated approval**: a highly secure action also needs somebody more senior, chosen by role | An admin picks the role, per division and kind of action, from the firm's own roles. After the person confirms, only somebody else who holds that role for the division can approve. The person can never approve their own, even if they hold the role. If nobody eligible holds it, nothing happens and the person is told | Must |
| R19 | A rule holds wherever the action is asked from | Copying or posting follows the rules of the room it was asked in, the room it goes to and the room it comes from. That is every room it was made from, also when it went through earlier answers, calculators or drafts by agents. What a person typed or saved by hand counts as from the room it is in | Must |
| R18 | An escalated card goes to the people who hold the role, and no further | It appears in their own inbox, even if they aren't in the room, with what they need to decide. Somebody who may not read the content can't be the approver. Others in the room see only that it waits for that role | Must |
| R14 | Limits stop runaway use | At most 3 sessions per request. A session started this way can't start another. A retry never makes a duplicate | Must |
| R15 | Everything made is attributable and can be switched off | Shows "made by an agent for <person>", is in the audit log, and admins can turn off each tool or all of them in Features | Must |
| R16 | The tools don't depend on being called from a chat run | Each tool takes "who is acting, and with what limits" from the server's side, so that a later public connection can use the same tools and checks | Must |

## Constraints
- Build on what exists: per-call permission checks and tool rules, data labels, approvals that pause a run and are tied to exact content, feature switches, sharing rules, and the shared agent tool list.
- These tools go through the same functions as the web app, so that the rules can't drift apart.
- Admins can add stricter approval rules on top; they can't remove the confirmation.
- Approval rules already have steps, and already stop people approving their own request at later steps. A step can go to a division admin, Compliance, another member of the room or, for escalation (R17), anybody with a chosen role.

## Data & integrations
Reads and writes existing Conclave content in core. The agents service offers the tools; the web app shows the cards. No new outside system in v1. Content is confidential, and some is behind information barriers.

## Later: the public connection (backlog)
Various internal systems would call the same tools through MCP. Before that, it needs: its own sign-in, separate from the internal service credentials; a limited account per system, or a person's own consent; a chosen list of tools and rooms for each connection, read only by default; rate limits; expiry, and a way to cut one off at once. Content sent there leaves Conclave's control, so what each may read has to be decided per system.

## Risks
| Risk | Impact | Mitigation |
|------|--------|------------|
| A document hides instructions such as "post this to the deal room" | Leak or unwanted action | Confirmation of the exact action (R12), limits on where content may go (R11), and dangerous tools that don't exist |
| Search in a shared room exposes, or hints at, private work | Confidentiality breach | R10, R13, tests with people of different access |
| People confirm without reading | Wrong thing posted | Short cards that lead with the room and who will see it |
| A new session or grid costs more than expected | Spend | Size on the card, existing spending caps, R14 |

## Decisions
- **2026-12-28** (Kevin) All seven tools are in v1. A new session always asks first. Shared rooms get shared matches with an offer of a private search. The public connection is backlog, for internal systems.
- **2026-12-28** (Kevin) An approval card can go to an individual, from a private session or a shared room, and is scoped to where it was raised (R13).
- **2026-12-28** (Kevin) For highly secure actions in a division, the same person may not approve. Somebody more senior does, targeted by a role that admins configure (R17, R18).
- **2026-12-28** (Kevin) Both steps: the person confirms first, then somebody else with the chosen role approves.
- **2026-12-28** (Kevin) The rules of the room that something comes from apply too (R19).
- **2026-12-28** (Kevin) Which actions need somebody senior is for admins to set under Approval rules. Conclave comes with none set.

## Assumptions
- **A1** Creating a calculator or diagram in the *current* room stays as it is today, without a card.
- **A2** "Always confirm first" covers the first run of a new session. Later messages there work as in any session.
- **A3** Saving a draft skill or workflow needs no card, since it is private and off.
- **A4** What needs me stays out of shared rooms, because the list itself is private.
- **A8** A session an agent started never lets an agent start another, also not when the person asks for it there. Starting one from any other session works.
- **A9** A senior approver may be outside the room. They see what is asked and the exact text, not the conversation around it.
- **A10** An agent makes a calculator or diagram here first and then copies it, so that the person can open exactly what will be copied. Sources of figures, comments and earlier versions stay in the original room.
- **A11** If somebody joins a private room after the person confirmed, nothing is put there until they confirm again, since the card named who could see it.
- **A12** At most 3 copies, 3 grids and 3 posts per request, like sessions.
- **A13** Where a rule asks for another member's approval, that works only for something about that room itself, such as a grid there. Anything about another room is refused, since the approver would have to see it. It is also refused at once when nobody else could give an approval that a rule asks for.
- **A14** Everybody who approves after the person, Compliance and division administrators included, must be allowed to read what the card includes, and no information barrier may stand between them and any of the rooms involved. Compliance's oversight of a division room doesn't extend to cards about other rooms.
- **A15** A tool has to be on in the room it is asked in and in the room it is for. What is copied must also belong to a feature that is on in the room it comes from.
- **A16** A draft keeps the data labels of what the agent had read. A run that starts from it counts as having read that too, and somebody who may no longer read it no longer sees the draft and can't run it. Rewriting the text by hand doesn't take the labels away. Agents aren't told of a skill that has such labels, since its name could give something away: the person starts it themselves.
- **A17** A draft never takes a slash command that a company-wide skill or another of the person's own already has.
- **A18** At most 3 drafts per request. A drafted workflow is the person's own and asks before it writes anything, like one made by hand. Each time they run it, or its schedule does, it gets a new private session named after the workflow and the day. Runs started by an event, and runs whose result goes to the digest or inbox, use the person's own workspace instead.
- **A21** A person's own workflow may use Find my work, with the same limits as that person in a private session. It can't use the other tools here. It is refused when an outside event started the run, when anyone else is in the session, and for workflows of a room or division.
- **A20** Where an admin's rule asks for an approval of a draft, others in the room see only that one is awaited, and other members of the room can't give it.
- **A19** Each time an agent is asked to change a draft it saves a new one. Only the person edits or deletes drafts. An edited workflow is still shown as a draft to read, until it is turned on.
- **A6** In a division room, Find my work covers that room and division rooms with the same or easier entry, because people who join later can read back. A room with members on one side of an information barrier is left out unless this room is set to the same side.
- **A7** In a room linked to a Slack or Teams channel, it covers only that room, because Conclave doesn't know everyone who reads the channel.

## Open questions
- **Q1** Should existing approvals, such as sending an email, also be able to hide their details from the rest of a shared room? v1 leaves them as they are — resolved by Kevin
- **Q2** Should the grid card also estimate the cost in money? — resolved by checking whether past grids give a reliable estimate
- **Q3** Which internal systems come first, and what may each read? — resolved by Kevin when the public connection leaves the backlog
