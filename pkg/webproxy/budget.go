package webproxy

// The pending budget of a session, and of all sessions, keeps a minimum for
// each class: control frames, carrier input, backend input, backend output
// and the downlink frames that the backend pump moves from it (handoff).
// A class can always reserve its unmet minimum. Beyond it, a class takes only
// free space that the unmet minimums of the other classes leave. Thus a full
// downlink cannot stop carrier input or backend input, a full uplink cannot
// stop the downlink, and handoff and backend input cannot take each other's
// share. Control frames are the exception: they may use all free space of a
// session, because a failed control frame closes a stream or the session.

// pendingClassCount is the number of pending classes.
const pendingClassCount = int(pendingBackendInput) + 1

// classCharges holds a cost and an item count for each pending class.
type classCharges struct {
	cost, items [pendingClassCount]int
}

func (c *classCharges) add(class pendingClass, cost, items int) {
	c.cost[class] += cost
	c.items[class] += items
}

func (c *classCharges) addAll(other classCharges) {
	for class := range pendingClassCount {
		c.cost[class] += other.cost[class]
		c.items[class] += other.items[class]
	}
}

func (c *classCharges) subtractAll(other classCharges) {
	for class := range pendingClassCount {
		c.cost[class] -= other.cost[class]
		c.items[class] -= other.items[class]
	}
}

func (c classCharges) total() (cost, items int) {
	for class := range pendingClassCount {
		cost += c.cost[class]
		items += c.items[class]
	}
	return cost, items
}

// unmet is what the minimums c of the classes that protect selects still
// lack beside usage.
func (c classCharges) unmet(usage classCharges, protect func(pendingClass) bool) (cost, items int) {
	for class := range pendingClassCount {
		if protect(pendingClass(class)) {
			cost += max(0, c.cost[class]-usage.cost[class])
			items += max(0, c.items[class]-usage.items[class])
		}
	}
	return cost, items
}

// sessionReservedClass reports a class whose minimum every session keeps for
// itself, also against other sessions. Carrier input and backend output
// share their global minimums between sessions.
func sessionReservedClass(class pendingClass) bool {
	return class == pendingControl || class == pendingHandoff || class == pendingBackendInput
}

// pendingCharge is one change of the global pending budget: positive values
// reserve, negative values release. For a session reserved class, over is
// the part beyond the minimum of the session, which sessions share.
type pendingCharge struct {
	class               pendingClass
	cost, items         int
	overCost, overItems int
}

// overPart is the part of a change delta of a session reserved class that
// lies beyond the minimum of the session, for its usage before the change.
// A reservation fills the unmet minimum first, and a release returns the part
// beyond the minimum first.
func overPart(delta, used, minimum int) int {
	if delta >= 0 {
		return delta - min(delta, max(0, minimum-used))
	}
	return -min(-delta, max(0, used-minimum))
}

// sessionMinimums returns the class minimums of one session. Control keeps
// its reserve, handoff and backend input split the backend handoff reserve,
// and carrier input and backend output share the rest (the base). Each of
// these two keeps one maximum batch for the other, but never so much that it
// cannot hold one maximum batch of its own. The minimums never exceed the
// session limit.
func sessionMinimums(limits Limits, factory bool) classCharges {
	var minimums classCharges
	controlCost, controlItems, _ := pendingControlReserve(limits)
	minimums.add(pendingControl, controlCost, controlItems)
	baseCost, baseItems := sessionPendingBase(limits, factory)
	outCost, upCost, outItems, upItems := directionReserves(limits, baseCost, baseItems, 0, 0)
	minimums.add(pendingUplink, upCost, upItems)
	minimums.add(pendingDownlink, outCost, outItems)
	if factory {
		handoffCost, handoffItems := backendHandoffReserve(limits)
		minimums.add(pendingHandoff, handoffCost/2, handoffItems/2)
		minimums.add(pendingBackendInput, handoffCost-handoffCost/2, handoffItems-handoffItems/2)
	}
	return minimums
}

// globalMinimums returns the class minimums of all sessions: the session
// reserved minimums of every session, and for carrier input and backend
// output a quarter of the rest of the global limit each, at least one
// maximum batch. The minimums never exceed the global limit.
func globalMinimums(limits Limits, factory bool) classCharges {
	session := sessionMinimums(limits, factory)
	var minimums classCharges
	for class := range pendingClassCount {
		if sessionReservedClass(pendingClass(class)) {
			minimums.cost[class] = session.cost[class] * limits.MaxSessions
			minimums.items[class] = session.items[class] * limits.MaxSessions
		}
	}
	baseBytes, baseItems := globalPendingLimits(limits, factory, pendingUplink)
	baseBytes, baseItems = max(0, baseBytes), max(0, baseItems)
	outBytes, upBytes, outItems, upItems := directionReserves(limits, baseBytes, baseItems, baseBytes/4, baseItems/4)
	minimums.add(pendingUplink, upBytes, upItems)
	minimums.add(pendingDownlink, outBytes, outItems)
	return minimums
}

// classCapacity is the most that class can hold within a limit when the
// other classes hold nothing. Control may use the whole limit of a session.
func classCapacity(limitCost, limitItems int, minimums classCharges, class pendingClass) (int, int) {
	if class == pendingControl {
		return limitCost, limitItems
	}
	cost, items := minimums.unmet(classCharges{}, func(other pendingClass) bool { return other != class })
	return limitCost - cost, limitItems - items
}
