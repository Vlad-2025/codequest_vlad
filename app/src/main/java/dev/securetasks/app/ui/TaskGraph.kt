package dev.securetasks.app.ui

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.drawscope.DrawScope
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.drawText
import androidx.compose.ui.text.rememberTextMeasurer
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import dev.securetasks.shared.EdgeDto
import dev.securetasks.shared.GroupDto
import dev.securetasks.shared.Groups
import dev.securetasks.shared.Membership
import dev.securetasks.shared.PersonDto
import dev.securetasks.shared.Policy
import dev.securetasks.shared.TaskActions
import dev.securetasks.shared.TaskDto
import dev.securetasks.shared.TaskStatus
import kotlin.math.atan2
import kotlin.math.cos
import kotlin.math.sin

private class Node(val userId: String, val label: String, val depth: Int, val edge: EdgeDto?) {
    val children = ArrayList<Node>()
    var x = 0f // in "leaf slots", set by layout()
}

/**
 * The delegation tree of one task, drawn on a Canvas:
 * nodes = people (group hand-offs are expanded into members), arrows = hand-offs,
 * 🔒 on an arrow = its signature checked out on this phone, colour = the task's status.
 */
@Composable
fun TaskGraph(
    d: TaskDto,
    people: Map<String, PersonDto>,
    groups: Map<String, GroupDto>,
    name: (String) -> String,
) {
    val measurer = rememberTextMeasurer()
    val root = remember(d, groups, people) { buildTree(d, groups, name) }
    val levels = (d.edges.maxOfOrNull { it.depth } ?: 0) + 1
    val leaves = remember(root) { layout(root) }
    val statusColor = when (d.status) {
        TaskStatus.DONE -> Color(0xFF2E7D32)
        TaskStatus.IN_PROGRESS -> Color(0xFF1E6FD9)
        else -> Color(0xFF757575)
    }
    val labelColor = MaterialTheme.colorScheme.onSurface
    val okEdges = remember(d, people) { d.edges.filter { edgeSignatureOk(it, d.id, people) }.toSet() }

    Column {
        Canvas(Modifier.fillMaxWidth().height((levels * 92).dp)) {
            val slot = size.width / maxOf(leaves, 1)
            val rowH = size.height / levels
            val r = 18.dp.toPx()
            fun pos(n: Node) = Offset(slot * (n.x + 0.5f), rowH * n.depth + rowH * 0.35f)

            fun drawNode(n: Node) {
                val p = pos(n)
                n.children.forEach { c ->
                    val q = pos(c)
                    val ok = c.edge != null && c.edge in okEdges
                    arrow(p, q, r, if (ok) Color(0xFF424242) else Color(0xFFC62828))
                    val mid = Offset((p.x + q.x) / 2, (p.y + q.y) / 2)
                    val mark = measurer.measure(if (ok) "🔒" else "⚠", TextStyle(fontSize = 12.sp))
                    drawText(mark, topLeft = Offset(mid.x - mark.size.width / 2f, mid.y - mark.size.height / 2f))
                    drawNode(c)
                }
                val isLastActor = n.userId == d.lastActorId
                drawCircle(if (n.depth == 0) Color(0xFF6A4C9C) else statusColor, radius = r, center = p)
                if (isLastActor) drawCircle(Color(0xFFFFB300), radius = r + 4.dp.toPx(), center = p, style = Stroke(width = 3.dp.toPx()))
                val text = measurer.measure(n.label, TextStyle(fontSize = 11.sp, color = labelColor))
                drawText(text, topLeft = Offset(p.x - text.size.width / 2f, p.y + r + 3.dp.toPx()))
            }
            drawNode(root)
        }
        Text(
            "Arrows = hand-offs · 🔒 signature verified on this phone · purple = creator · " +
                "colour = status (${d.status.replace('_', ' ')}) · yellow ring = last change · " +
                "${levels - 1} of ${Policy.MAX_DELEGATION_DEPTH} levels used",
            style = MaterialTheme.typography.bodySmall,
        )
    }
}

private fun DrawScope.arrow(from: Offset, to: Offset, r: Float, color: Color) {
    val angle = atan2(to.y - from.y, to.x - from.x)
    val start = Offset(from.x + r * cos(angle), from.y + r * sin(angle))
    val end = Offset(to.x - r * cos(angle), to.y - r * sin(angle))
    drawLine(color, start, end, strokeWidth = 2.dp.toPx())
    val head = 9.dp.toPx()
    val path = Path().apply {
        moveTo(end.x, end.y)
        lineTo(end.x - head * cos(angle - 0.45f), end.y - head * sin(angle - 0.45f))
        lineTo(end.x - head * cos(angle + 0.45f), end.y - head * sin(angle + 0.45f))
        close()
    }
    drawPath(path, color)
}

/** Creator at the top; each hand-off adds the recipient (or every member of the group) under the giver. */
private fun buildTree(d: TaskDto, groups: Map<String, GroupDto>, name: (String) -> String): Node {
    val root = Node(d.creatorId, name(d.creatorId), 0, null)
    val byUser = HashMap<String, Node>().apply { put(d.creatorId, root) }
    for (e in d.edges.sortedBy { it.depth }) {
        val parent = byUser[e.fromId] ?: continue
        if (e.toId.startsWith(Groups.TARGET_PREFIX)) {
            val g = groups[e.toId.removePrefix(Groups.TARGET_PREFIX)] ?: continue
            g.members.map { it.userId }.filter { it !in byUser }.forEach { uid ->
                val n = Node(uid, "${name(uid)} [${g.name}]", e.depth, e)
                parent.children += n
                byUser[uid] = n
            }
        } else if (e.toId !in byUser) {
            val n = Node(e.toId, name(e.toId), e.depth, e)
            parent.children += n
            byUser[e.toId] = n
        }
    }
    return root
}

/** Simple tidy layout: leaves get consecutive slots, parents sit above the middle of their children. */
private fun layout(root: Node): Int {
    var next = 0f
    fun place(n: Node) {
        if (n.children.isEmpty()) {
            n.x = next; next += 1f
        } else {
            n.children.forEach { place(it) }
            n.x = (n.children.first().x + n.children.last().x) / 2f
        }
    }
    place(root)
    return next.toInt()
}

/** Is this hand-off signed by its giver and does it say exactly what the record says? */
private fun edgeSignatureOk(e: EdgeDto, taskId: String, people: Map<String, PersonDto>): Boolean {
    val st = runCatching { TaskActions.parse(e.statement) }.getOrNull() ?: return false
    if (st.action != TaskActions.DELEGATE || st.taskId != taskId || st.actorId != e.fromId || st.target != e.toId || st.depth != e.depth) return false
    val key = people[e.fromId]?.identityKey ?: return false
    return Membership.verify(key, e.statement, e.signature)
}
